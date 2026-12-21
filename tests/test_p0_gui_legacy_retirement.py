"""Architecture evidence for #354 / #283-A: legacy GUI live-repair retirement.

These tests make the boundary explicit rather than relying on the shim alone:
the default product GUI path is the persisted RepairJobV1 / four-workspace Jobs
surface; the old independent live driver is a retired shim plus an isolated
legacy reference that cannot execute without explicit opt-in.
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "scripts" / "gui_live_repair.py"
REFERENCE = ROOT / "tests" / "legacy" / "gui_live_repair_reference.py"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_legacy_shim_is_retired_without_repair_implementation() -> None:
    source = SHIM.read_text(encoding="utf-8")
    imports = _imports(SHIM)
    assert not any(name.startswith(("pipeline", "benchmark", "app")) for name in imports)
    assert "legacy_gui_live_repair_retired" in source
    assert "RepairJobV1" in source
    assert "BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR" not in source
    assert REFERENCE.is_file()
    reference_source = REFERENCE.read_text(encoding="utf-8")
    assert "BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR" in reference_source
    assert "legacy_gui_live_repair_retired" in reference_source

    env = dict(os.environ)
    env.pop("BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR", None)
    proc = subprocess.run(
        [sys.executable, str(SHIM), "--case-id", "cwe476-null-deref-stderr-01"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 3, proc.stdout[-300:] + proc.stderr[-300:]
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["status"] == "retired"
    assert payload["error"] == "legacy_gui_live_repair_retired"
    assert payload["production_path_allowed"] is False
    assert payload["executed"] is False


def test_default_gui_path_is_jobs_service_not_legacy_driver() -> None:
    api_src = (ROOT / "app" / "api.py").read_text(encoding="utf-8")
    workspaces_src = (ROOT / "app" / "workspaces.py").read_text(encoding="utf-8")

    # The four-workspace product surface is the persisted Jobs/RepairJob path.
    assert '@router.get("/workspaces/jobs"' in api_src
    assert '@router.get("/workspaces/jobs/{task_id}"' in api_src
    assert "def view(" in workspaces_src
    assert "project the four workspaces from the persisted" in api_src.lower()
    assert 'RUNNER = ROOT / "scripts" / "run_task.py"' in workspaces_src
    assert "pipeline" not in {
        name.split(".")[0] for name in _imports(ROOT / "app" / "workspaces.py")
    }

    # Before #355 the only production call site of the legacy path is
    # /pipeline/live, which invokes the retired shim; after #355 that route is
    # removed (or returns 410) and the call site count is zero. No workspace/
    # Jobs path invokes the old driver in either state.
    legacy_call_sites = api_src.count('"scripts" / "gui_live_repair.py"')
    if '@router.post("/pipeline/live"' in api_src:
        assert legacy_call_sites <= 1
    else:
        assert legacy_call_sites == 0
    assert "gui_live_repair" not in {
        name.replace("_", ".") for name in _imports(ROOT / "app" / "workspaces.py")
    }
    assert "gui_live_repair_reference" not in api_src
    assert "gui_live_repair_reference" not in workspaces_src
    assert workspaces_src.count("scripts/gui_live_repair.py") == 1  # explanatory note only

    # No production module imports or embeds the legacy reference implementation.
    for directory in ("app", "pipeline", "scripts"):
        for path in (ROOT / directory).rglob("*.py"):
            if path == SHIM:
                continue
            text = path.read_text(encoding="utf-8")
            assert "gui_live_repair_reference" not in text, path


def test_legacy_docs_record_retirement() -> None:
    for relative in (
        "docs/plan/31-open-strategy-evolution.md",
        "docs/plan/33-generality-progress-reset.md",
        "docs/plan/36-legacy-api-compatibility-boundary.md",
        "docs/plan/38-legacy-facade-wrappers.md",
        "benchmark/b-line/tools/README.md",
    ):
        text = (ROOT / relative).read_text(encoding="utf-8")
        assert "Retirement note (2026-12-18" in text, relative
        assert "#354" in text, relative
        assert "RepairJobV1" in text, relative
