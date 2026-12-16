"""Tests for scripts/check_import_boundaries.py (module:infra)."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.check_import_boundaries import main
from scripts.module_registry import load_registry

SEATS = {
    "M2": "@m2",
    "M3": "@m3",
    "M4": "@m4",
    "M5": "@m5",
}


def _module(
    module_id: str,
    seat: str,
    paths: list[str],
    may_depend_on: list[str] | None = None,
) -> dict[str, object]:
    return {
        "id": module_id,
        "title": module_id,
        "seat": seat,
        "owner": SEATS[seat],
        "paths": paths,
        "may_depend_on": may_depend_on or [],
        "forbidden_paths": [],
        "interfaces": [],
        "gate": "G0",
    }


def _make_root(
    tmp_path: Path,
    files: dict[str, str],
    modules: list[dict[str, object]] | None = None,
) -> Path:
    registry = {
        "schema_version": 1,
        "seats": SEATS,
        "module_label_prefix": "module:",
        "integration_label": "module:integration",
        "ignored_prefixes": ["var/", "__pycache__/", ".git/"],
        "modules": modules
        or [
            _module("contract", "M2", ["schemas/"]),
            _module("infra", "M2", ["scripts/", "tests/", "modules.json"], ["contract"]),
            _module("repair", "M5", ["pipeline/repair/"], ["contract"]),
            _module("verify", "M3", ["pipeline/verify/", "tests/verify/"], ["contract"]),
        ],
    }
    (tmp_path / "modules.json").write_text(json.dumps(registry), encoding="utf-8")
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def test_declared_infra_to_contract_import_is_allowed(
    tmp_path: Path, capsys: object
) -> None:
    root = _make_root(
        tmp_path,
        {
            "schemas/semantics.py": "VALUE = 1\n",
            "scripts/tool.py": "from schemas.semantics import VALUE\n",
        },
    )
    code = main(["--root", str(root), "--files", "scripts/tool.py", "--labels", "module:infra"])
    assert code == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "allowed cross-module imports" in out


def test_undeclared_verify_to_repair_import_is_rejected(tmp_path: Path, capsys: object) -> None:
    root = _make_root(
        tmp_path,
        {
            "pipeline/repair/engine.py": "def run():\n    return 1\n",
            "pipeline/verify/check.py": (
                "from pipeline.repair.engine import run\n"
            ),
        },
        modules=[
            _module("contract", "M2", ["schemas/"]),
            _module("infra", "M2", ["scripts/", "tests/", "modules.json"], ["contract"]),
            _module("repair", "M5", ["pipeline/repair/"], ["contract"]),
            _module("verify", "M3", ["pipeline/verify/", "tests/verify/"], ["contract"]),
        ],
    )
    code = main(["--root", str(root), "--files", "pipeline/verify/check.py"])
    assert code == 1
    err = capsys.readouterr().err  # type: ignore[attr-defined]
    assert "pipeline.repair" in err
    assert "module:verify" in err


def test_same_module_relative_and_stdlib_imports_are_allowed(
    tmp_path: Path, capsys: object
) -> None:
    root = _make_root(
        tmp_path,
        {
            "pipeline/verify/a.py": "VALUE = 1\n",
            "pipeline/verify/b.py": "import json\nfrom .a import VALUE\n",
        },
        modules=[
            _module("contract", "M2", ["schemas/"]),
            _module(
                "infra", "M2", ["scripts/", "tests/", "modules.json"], ["contract"]
            ),
            _module("verify", "M3", ["pipeline/verify/", "tests/verify/"], []),
        ],
    )
    code = main(["--root", str(root), "--files", "pipeline/verify/b.py"])
    assert code == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "no cross-module imports" in out


def test_relative_cross_module_import_is_rejected(tmp_path: Path, capsys: object) -> None:
    root = _make_root(
        tmp_path,
        {
            "pipeline/repair/engine.py": "def run():\n    return 1\n",
            "pipeline/verify/check.py": "from ..repair.engine import run\n",
        },
        modules=[
            _module("contract", "M2", ["schemas/"]),
            _module(
                "infra", "M2", ["scripts/", "tests/", "modules.json"], ["contract"]
            ),
            _module("repair", "M5", ["pipeline/repair/"], ["contract"]),
            _module("verify", "M3", ["pipeline/verify/", "tests/verify/"], ["contract"]),
        ],
    )
    code = main(["--root", str(root), "--files", "pipeline/verify/check.py"])
    assert code == 1
    err = capsys.readouterr().err  # type: ignore[attr-defined]
    assert "pipeline.repair" in err


def test_test_files_are_exempt_from_import_boundary_check(
    tmp_path: Path, capsys: object
) -> None:
    root = _make_root(
        tmp_path,
        {
            "pipeline/repair/engine.py": "def run():\n    return 1\n",
            "tests/verify/test_x.py": "from pipeline.repair.engine import run\n",
        },
    )
    code = main(["--root", str(root), "--files", "tests/verify/test_x.py"])
    assert code == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "exempt test files: 1" in out


def test_integration_label_allows_cross_module_harness(
    tmp_path: Path, capsys: object
) -> None:
    root = _make_root(
        tmp_path,
        {
            "scripts/ws2d_acceptance.py": (
                "from pipeline.verify.check import main\n"
            ),
            "tests/ws2d/test_harness.py": "def test_smoke(): pass\n",
            "docs/e2e/evidence.md": "acceptance evidence\n",
            "docs/plan/39-ws2d-acceptance.md": "acceptance plan\n",
        },
    )
    code = main(
        [
            "--root",
            str(root),
            "--files",
            "scripts/ws2d_acceptance.py",
            "tests/ws2d/test_harness.py",
            "docs/e2e/evidence.md",
            "docs/plan/39-ws2d-acceptance.md",
            "--labels",
            "module:integration,type:test,priority:P0",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "scoped acceptance harness" in out


def test_integration_label_rejects_paths_outside_harness_allowlist(
    tmp_path: Path, capsys: object
) -> None:
    root = _make_root(
        tmp_path,
        {
            "scripts/ws2d_acceptance.py": "def run(): pass\n",
            "pipeline/repair/engine.py": "def repair(): pass\n",
        },
    )
    code = main(
        [
            "--root",
            str(root),
            "--files",
            "scripts/ws2d_acceptance.py",
            "pipeline/repair/engine.py",
            "--labels",
            "module:integration,type:test",
        ]
    )
    assert code == 1
    err = capsys.readouterr().err  # type: ignore[attr-defined]
    assert "pipeline/repair/engine.py" in err
    assert "not allowlisted" in err


def test_integration_label_requires_type_test(
    tmp_path: Path, capsys: object
) -> None:
    root = _make_root(
        tmp_path,
        {"scripts/ws2d_acceptance.py": "def run(): pass\n"},
    )
    code = main(
        [
            "--root",
            str(root),
            "--files",
            "scripts/ws2d_acceptance.py",
            "--labels",
            "module:integration,priority:P0",
        ]
    )
    assert code == 1
    err = capsys.readouterr().err  # type: ignore[attr-defined]
    assert "requires the type:test label" in err


def test_importlib_import_module_cross_module_dependency_is_rejected(
    tmp_path: Path, capsys: object
) -> None:
    root = _make_root(
        tmp_path,
        {
            "pipeline/repair/engine.py": "def run(): return 1\n",
            "pipeline/verify/check.py": (
                "import importlib as il\n"
                "def load():\n"
                "    return il.import_module('pipeline.repair.engine')\n"
            ),
        },
    )
    code = main(["--root", str(root), "--files", "pipeline/verify/check.py"])
    assert code == 1
    err = capsys.readouterr().err  # type: ignore[attr-defined]
    assert "pipeline.repair.engine" in err
    assert "may_depend_on" in err


def test_computed_dynamic_import_is_rejected_fail_closed(
    tmp_path: Path, capsys: object
) -> None:
    root = _make_root(
        tmp_path,
        {
            "pipeline/verify/check.py": (
                "from importlib import import_module as load\n"
                "def load_module(name):\n"
                "    return load(name)\n"
            ),
        },
    )
    code = main(["--root", str(root), "--files", "pipeline/verify/check.py"])
    assert code == 1
    err = capsys.readouterr().err  # type: ignore[attr-defined]
    assert "dynamic import target is not a static string" in err


def test_relative_dynamic_imports_are_rejected_fail_closed(
    tmp_path: Path, capsys: object
) -> None:
    root = _make_root(
        tmp_path,
        {
            "pipeline/verify/check.py": (
                "from importlib import import_module as load\\n"
                "def load_relative():\\n"
                "    return load('.repair', package='pipeline')\\n"
                "def load_level():\\n"
                "    return __import__('pipeline.repair.engine', globals(), locals(), (), 1)\\n"
            ),
        },
    )
    code = main(["--root", str(root), "--files", "pipeline/verify/check.py"])
    assert code == 1
    err = capsys.readouterr().err  # type: ignore[attr-defined]
    assert "dynamic import target is not a static string" in err


def test_declared_label_mismatch_is_rejected(tmp_path: Path, capsys: object) -> None:
    root = _make_root(tmp_path, {"scripts/tool.py": "VALUE = 1\n"})
    code = main(["--root", str(root), "--files", "scripts/tool.py", "--labels", "module:repair"])
    assert code == 1
    err = capsys.readouterr().err  # type: ignore[attr-defined]
    assert "outside module repair" in err


def test_dependency_cycle_is_rejected(tmp_path: Path, capsys: object) -> None:
    root = _make_root(
        tmp_path,
        {"scripts/tool.py": "VALUE = 1\n"},
        modules=[
            _module("contract", "M2", ["schemas/"], ["infra"]),
            _module("infra", "M2", ["scripts/", "tests/", "modules.json"], ["contract"]),
        ],
    )
    code = main(["--root", str(root), "--files", "scripts/tool.py"])
    assert code == 2
    err = capsys.readouterr().err  # type: ignore[attr-defined]
    assert "dependency cycle" in err


def test_repository_release_tool_and_checker_respect_declared_dependencies(
    capsys: object,
) -> None:
    root = Path(__file__).resolve().parents[1]
    registry = load_registry(root / "modules.json")
    infra = next(module for module in registry.modules if module.id == "infra")
    assert {"contract", "repair", "verify"} <= set(infra.may_depend_on)
    code = main(
        [
            "--root",
            str(root),
            "--files",
            "scripts/evidence_release.py",
            "scripts/check_import_boundaries.py",
            "--labels",
            "module:infra",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    assert "allowed cross-module imports" in out
