"""The GUI data layer must stay independent of pipeline internals and the network.

Issue #283: the unified workspaces may call the public Jobs and Strategy Authoring
CLIs as subprocesses (the documented public boundaries), but they must never
import any pipeline module, read network clients, or import app.backend. This
test inspects AST imports and allows only the exact public authoring CLI module
token; repair/verify module tokens remain forbidden everywhere in app/*.py.
"""

from __future__ import annotations

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[2] / "app"

FORBIDDEN_MODULE_PREFIXES = (
    "pipeline.verify",
    "pipeline.repair",
    "pipeline.ai",
    "app.backend",
    "requests",
    "httpx",
    "urllib.request",
    "http.client",
)
FORBIDDEN_TEXT = (
    "pipeline.verify",
    "pipeline.repair",
    "app.backend",
    "requests",
    "httpx",
    "urllib.request",
    "http.client",
)
ALLOWED_PUBLIC_CLI_TOKEN = "pipeline.ai.strategy_authoring"


def _imported_modules(tree: ast.AST) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
        elif isinstance(node, ast.Call):
            func = node.func
            name = (
                func.id
                if isinstance(func, ast.Name)
                else (func.attr if isinstance(func, ast.Attribute) else "")
            )
            if name in {"__import__", "import_module"}:
                modules.add("<dynamic import>")
    return modules


def test_gui_data_layer_has_no_pipeline_or_network_imports() -> None:
    sources = sorted(APP.glob("*.py"))
    assert sources, "app package has no Python modules"
    for source in sources:
        text = source.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(source))
        imported = _imported_modules(tree)
        assert "<dynamic import>" not in imported, f"{source.name} uses dynamic imports"
        for module in imported:
            for forbidden in FORBIDDEN_MODULE_PREFIXES:
                assert not (module == forbidden or module.startswith(forbidden + ".")), (
                    f"{source.name} imports {module}"
                )
        for forbidden in FORBIDDEN_TEXT:
            assert forbidden not in text, f"{source.name} imports/mentions {forbidden}"
        # The only permitted 'pipeline.ai' reference is the exact public CLI
        # module token used as a subprocess argv value; no other token/submodule.
        remainder = text.replace(ALLOWED_PUBLIC_CLI_TOKEN, "")
        assert "pipeline.ai" not in remainder, f"{source.name} references a non-public ai module"
        if ALLOWED_PUBLIC_CLI_TOKEN in text:
            constants = {
                node.value
                for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, str)
            }
            assert any(ALLOWED_PUBLIC_CLI_TOKEN in value for value in constants), (
                f"{source.name} uses the public authoring CLI token outside a string constant"
            )
