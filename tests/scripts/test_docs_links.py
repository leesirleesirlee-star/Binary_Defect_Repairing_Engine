"""Tests for P2-5 docs link/index hygiene checker."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check_docs_links.py"


def _load():
    spec = importlib.util.spec_from_file_location("check_docs_links_t", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = _load()

AUTHORITY = (
    "34-generality-delivery-plan.md",
    "35-evidence-ledger.md",
    "36-legacy-api-compatibility-boundary.md",
    "37-project-closeout-execution-backlog.md",
)


def _make_repo(root: Path) -> None:
    (root / "docs" / "plan").mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text("# Root\n\nSee [docs](docs/README.md).\n", encoding="utf-8")
    (root / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    for name in AUTHORITY:
        (root / "docs" / "plan" / name).write_text(f"# {name}\n", encoding="utf-8")
    rows = "\n".join(f"| [{name}](plan/{name}) | plan |" for name in AUTHORITY)
    (root / "docs" / "README.md").write_text(
        f"# Docs\n\n| Document | Purpose |\n|---|---|\n{rows}\n", encoding="utf-8"
    )


def test_repository_docs_hygiene_passes() -> None:
    errors, stats = mod.check_docs_links(ROOT)
    assert errors == []
    assert stats["docs"] > 0
    assert stats["relative_links"] > 0
    assert stats["authority_links"] == 4
    assert mod.main(["--root", str(ROOT)]) == 0


def test_broken_relative_link_is_reported(tmp_path: Path) -> None:
    _make_repo(tmp_path)
    (tmp_path / "docs" / "guide.md").write_text(
        "# Guide\n\n[ok](README.md)\n[broken](missing.md)\n", encoding="utf-8"
    )
    errors, _stats = mod.check_docs_links(tmp_path)
    assert [e["code"] for e in errors] == ["broken_link"]
    assert errors[0]["doc"] == "docs/guide.md"
    assert errors[0]["target"] == "missing.md"
    assert mod.main(["--root", str(tmp_path)]) == 1


def test_external_anchor_fenced_and_special_links_are_handled(tmp_path: Path) -> None:
    _make_repo(tmp_path)
    (tmp_path / "docs" / "guide one.md").write_text("# Guide One\n", encoding="utf-8")
    (tmp_path / "docs" / "links.md").write_text(
        "\n".join(
            [
                "# Links",
                "",
                "- [external](https://example.com/missing)",
                "- [mail](mailto:someone@example.com)",
                "- [anchor](#section)",
                "- [local](#section)",
                '- [encoded](<guide%20one.md> "title")',
                "",
                "```markdown",
                "[not-a-link](missing.md)",
                "```",
                "",
                "Inline: [real](README.md).",
            ]
        ),
        encoding="utf-8",
    )
    errors, stats = mod.check_docs_links(tmp_path)
    assert errors == []
    assert stats["relative_links"] >= 2


def test_authority_plan_file_and_link_are_required(tmp_path: Path) -> None:
    _make_repo(tmp_path)
    (tmp_path / "docs" / "plan" / "35-evidence-ledger.md").unlink()
    errors, _stats = mod.check_docs_links(tmp_path)
    assert any(e["code"] == "missing_authority_plan" for e in errors)

    _make_repo(tmp_path)
    readme = tmp_path / "docs" / "README.md"
    text = readme.read_text(encoding="utf-8")
    readme.write_text(
        text.replace("| [35-evidence-ledger.md](plan/35-evidence-ledger.md) | plan |\n", ""),
        encoding="utf-8",
    )
    errors, stats = mod.check_docs_links(tmp_path)
    assert [e["code"] for e in errors] == ["missing_authority_link"]
    assert stats["authority_links"] == 3
    assert mod.main(["--root", str(tmp_path)]) == 1


def test_missing_docs_readme_is_reported(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    errors, stats = mod.check_docs_links(tmp_path)
    assert [e["code"] for e in errors] == ["missing_authority_index"]
    assert stats["authority_links"] == 0
