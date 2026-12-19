"""Boundary guard for offline research/evidence scripts.

Research scripts may call low-level apply helpers, but their outputs are not
formal repair results: they must never be written into formal task/artifact
roots consumed by Jobs/GUI/CLI/Verifier/Release, and their summaries carry an
explicit research-only marker. Product entry points go through the protected
public Jobs execution boundary instead.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

RESEARCH_ARTIFACT_USE = "research_only"
FORMAL_OUTPUT_ROOTS = ("var/artifacts", "var/tasks", "var/events", "var/outcomes")


class ResearchBoundaryError(ValueError):
    """Research output attempted to enter a formal artifact root."""

    def __init__(self, code: str, path: str):
        super().__init__(code + ": " + path)
        self.code = code
        self.path = path


def ensure_research_output_path(repo_root: str | Path, path: str | Path) -> Path:
    """Return resolved path or raise if it targets formal output roots."""
    root = Path(repo_root).resolve()
    target = Path(path).resolve(strict=False)
    for relative in FORMAL_OUTPUT_ROOTS:
        formal = (root / relative).resolve(strict=False)
        if target == formal or formal in target.parents:
            raise ResearchBoundaryError("research_output_inside_formal_root", str(target))
    return target


def research_marker() -> dict[str, Any]:
    """Explicit non-formal artifact marker for research/evidence outputs."""
    return {
        "artifact_use": RESEARCH_ARTIFACT_USE,
        "research_only": True,
        "formal_verified": False,
        "release_authorized": False,
    }
