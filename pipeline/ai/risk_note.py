"""P2 risk-note critic: a separate, advisory, untrusted reviewer (issue #122).

The critic is a different agent than the patch author (a different model and a
different role) and writes a short risk note about the patch. The note is
advisory only, is labelled untrusted, and is never read by the verdict path —
the deterministic verifier remains the only writer of the verdict.
"""

from __future__ import annotations

import json
import os

from .provider import ProviderError, call_chat

RISK_NOTE_LABEL = "untrusted reference"

_CRITIC_SYSTEM = (
    "You are a separate, critical reviewer of a binary repair patch. List the "
    "unhandled edge cases and residual risks in one short paragraph. Your note "
    "is advisory and untrusted; it never decides whether the patch is correct."
)


def critic_model(author_model: str | None = None) -> str:
    """Return the critic model, which differs from the patch-author model."""
    explicit = os.environ.get("DEEPSEEK_RISK_MODEL")
    if explicit:
        return explicit
    author = author_model or os.environ.get("DEEPSEEK_MODEL")
    return "deepseek-flash" if author == "deepseek-v4-pro" else "deepseek-v4-pro"


def write_risk_note(
    patch: dict,
    *,
    api_key: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> dict:
    """Call the separate critic and return an untrusted advisory note.

    Returns ``{"label": RISK_NOTE_LABEL, "note": str | None, "model": str}``.
    The caller renders the note; nothing here influences a verdict.
    """
    api_key = api_key or os.environ.get("DEEPSEEK_API_KEY")
    model = model or critic_model()
    if not api_key:
        raise ProviderError("DEEPSEEK_API_KEY is not set")

    user = json.dumps({"patch": patch}, sort_keys=True)
    response = call_chat(_CRITIC_SYSTEM, user, api_key, model, base_url=base_url)
    try:
        note = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        note = None
    return {
        "label": RISK_NOTE_LABEL,
        "note": note if isinstance(note, str) else None,
        "model": model,
    }
