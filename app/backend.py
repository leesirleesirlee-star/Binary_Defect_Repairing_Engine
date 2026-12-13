"""Execution-backend registry behind the Job API (integration design section 1).

The UI/pipeline talk to a Job API with three verbs::

    submit(files)  -> job_id
    status(job_id) -> {state, stage}
    result(job_id) -> {verdict, evidence, artifacts}

GitHub Actions Linux is the only real execution backend today. The SaaS managed
sandbox and the private/air-gapped sandbox are placeholder interfaces only:
defined here, not implemented, so the UI can list them honestly without wiring
them. The concrete submit/status/result verbs are the existing task endpoints
(upload/start -> submit, the SSE event stream -> status, verdict + manifest ->
result); this registry pins the backend names and their implemented state.
"""

from __future__ import annotations

from typing import Any

BACKENDS: dict[str, dict[str, Any]] = {
    "github-linux": {
        "label_zh": "GitHub Linux（唯一真实执行后端）",
        "label_en": "GitHub Linux (real)",
        "implemented": True,
    },
    "managed-sandbox": {
        "label_zh": "托管沙箱 SaaS（占位接口）",
        "label_en": "managed sandbox (placeholder)",
        "implemented": False,
    },
    "private-sandbox": {
        "label_zh": "私有 / air-gapped 沙箱（占位接口）",
        "label_en": "private sandbox (placeholder)",
        "implemented": False,
    },
}

DEFAULT_BACKEND = "github-linux"


def list_backends() -> list[dict[str, Any]]:
    """Return the backend registry rows for the console selector."""
    return [{"id": backend_id, **meta} for backend_id, meta in BACKENDS.items()]


def ensure_supported(backend: str) -> str:
    """Return the backend id, or fail closed on unknown/placeholder backends."""
    if backend not in BACKENDS:
        raise ValueError("unknown_backend: " + backend)
    if not BACKENDS[backend]["implemented"]:
        raise NotImplementedError(backend + " is a placeholder interface, not implemented")
    return backend
