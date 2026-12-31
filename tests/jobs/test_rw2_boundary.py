"""Boundary tests: R-W2 reference model is not wired into production paths."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / "pipeline/jobs/rw2_claim_model.py"
ALLOWED_IMPORTS = {
    "__future__",
    "hashlib",
    "json",
    "dataclasses",
    "enum",
    "typing",
}
FORBIDDEN_TEXT = (
    "s1_engine",
    "pipeline.repair",
    "pipeline.verify",
    "pipeline.guest",
    "os.system",
    "apply_plan",
    "apply_guard_plan",
)


def test_reference_model_imports_only_stdlib_pure_modules() -> None:
    tree = ast.parse(MODEL.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS
    text = MODEL.read_text(encoding="utf-8")
    for marker in FORBIDDEN_TEXT:
        assert marker not in text, marker
    assert "REFERENCE_MODEL_ONLY = True" in text
    assert "NON-PRODUCTION" in text


def test_reference_model_is_not_imported_by_production_modules() -> None:
    offenders: list[str] = []
    for base in (ROOT / "pipeline", ROOT / "app", ROOT / "scripts"):
        if not base.exists():
            continue
        for path in base.rglob("*.py"):
            if path == MODEL:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "rw2_claim_model" in text or "ClaimCoordinator" in text:
                offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []


def test_reference_model_does_not_replace_execute_s1_job_signature() -> None:
    source = (ROOT / "pipeline/jobs/s1_service.py").read_text(encoding="utf-8")
    assert "def execute_s1_job(" in source
    assert "rw2_claim_model" not in source
    cli = (ROOT / "pipeline/jobs/__main__.py").read_text(encoding="utf-8")
    assert "rw2_claim_model" not in cli
