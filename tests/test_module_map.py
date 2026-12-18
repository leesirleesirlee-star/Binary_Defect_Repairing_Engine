"""Tests for the module registry and the CI scope check."""

from __future__ import annotations

import pytest

from scripts.check_modules import main
from scripts.module_registry import is_ignored, load_registry, match_path, validate_registry

REGISTRY = load_registry()


def test_registry_is_structurally_valid() -> None:
    assert validate_registry(REGISTRY) == []


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("app/main.py", "gui"),
        ("app/templates/base.html", "gui"),
        ("tests/app/test_render.py", "gui"),
        ("pipeline/analyze/disasm.py", "analysis"),
        ("pipeline/ai/client.py", "ai"),
        ("prompts/fix_plan.txt", "ai"),
        ("pipeline/audit/run.py", "audit"),
        ("docs/audit/report.md", "audit"),
        ("pipeline/repair/patch.py", "repair"),
        ("pipeline/verify/verdict.py", "verify"),
        ("tests/verify/test_verdict.py", "verify"),
        ("fixtures/stack-overflow-01/vuln.elf", "fixture"),
        ("guest/run_cases.py", "guest"),
        ("schemas/ContractV1.json", "contract"),
        ("docs/interfaces/README.md", "contract"),
        ("docs/adr/0001-scope.md", "contract"),
        ("tests/contract/test_schema.py", "contract"),
        ("pipeline/jobs/admission.py", "jobs"),
        ("tests/jobs/test_admission.py", "jobs"),
        ("docs/jobs/admission.md", "jobs"),
        ("docs/plan/00-mvp2-roadmap.md", "infra"),
        ("README.md", "infra"),
        ("scripts/check_modules.py", "infra"),
        ("pipeline/README.md", "infra"),
    ],
)
def test_match_path(path: str, expected: str) -> None:
    module = match_path(path, REGISTRY)
    assert module is not None, path
    assert module.id == expected, path


def test_unknown_path_is_unowned() -> None:
    assert match_path("src/foo.py", REGISTRY) is None


def test_ignored_runtime_path() -> None:
    assert is_ignored("var/jobs/x.json", REGISTRY)
    assert is_ignored("__pycache__/x.pyc", REGISTRY)
    assert not is_ignored("app/main.py", REGISTRY)


def test_cli_accepts_declared_module(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--files", "app/main.py", "--labels", "module:gui"])
    assert code == 0, capsys.readouterr()
    assert "gui" in capsys.readouterr().out


def test_cli_rejects_file_outside_declared_module(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(
        [
            "--files",
            "app/main.py",
            "pipeline/repair/patch.py",
            "--labels",
            "module:gui",
        ]
    )
    assert code == 1
    assert "outside module gui" in capsys.readouterr().err


def test_cli_rejects_missing_label(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--files", "app/main.py", "--labels", ""])
    assert code == 1
    assert "exactly one module:" in capsys.readouterr().err


def test_cli_rejects_unowned_file(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--files", "src/foo.py"])
    assert code == 1
    assert "unowned: src/foo.py" in capsys.readouterr().err


def test_cli_allows_integration_cross_module(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "--files",
            "app/main.py",
            "pipeline/repair/patch.py",
            "--labels",
            "module:integration",
        ]
    )
    assert code == 0
    assert "declared module: integration" in capsys.readouterr().out


def test_project_owner_governance_baseline() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    jobs = match_path("pipeline/jobs/admission.py", REGISTRY)
    assert jobs is not None
    assert jobs.id == "jobs"
    assert jobs.owner == "@huajinyao"
    assert set(jobs.may_depend_on) == {"contract", "analysis", "repair", "verify"}
    # contract/infra/jobs are implemented by M2 (@huajinyao); approval for
    # ordinary paths is the M1/M3/M4/M5 pool, while the named exclusive
    # verification/guest/fixture-test paths use the author-conditional M3/M1
    # rule (M3 primary; M1 alternate only for M3-authored PRs).
    contract = match_path("schemas/RepairJobV1.schema.json", REGISTRY)
    assert contract is not None and contract.owner == "@huajinyao"
    infra = match_path("AGENTS.md", REGISTRY)
    assert infra is not None and infra.owner == "@huajinyao"
    pool = ("@leesirleesirlee-star", "@chenfanaichifan",
            "@hxw64", "@lyz200807")
    owners = (root / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    code_owner_lines = [
        line.strip() for line in owners.splitlines()
        if line.strip() and not line.strip().startswith("#")]
    assert code_owner_lines
    exclusive_prefixes = (
        "/pipeline/verify/",
        "/tests/verify/",
        "/guest/",
        "/tests/guest/",
        "/fixtures/",
        "/tests/fixture/",
        "/.github/CODEOWNERS",
        "/.github/workflows/",
        "/scripts/check_governance_approvals.py",
        "/tests/scripts/test_check_governance_approvals.py",
    )
    exclusive_lines = [
        stripped for stripped in code_owner_lines
        if stripped.startswith(exclusive_prefixes)
    ]
    assert len(exclusive_lines) == len(exclusive_prefixes)
    for stripped in exclusive_lines:
        assert stripped.split()[1:] == ["@chenfanaichifan", "@leesirleesirlee-star"], stripped
        assert "@huajinyao" not in stripped, stripped
        assert "@hxw64" not in stripped and "@lyz200807" not in stripped, stripped
    # /docs/fixture/ is deliberately ordinary docs under the four-person pool.
    assert not any(
        stripped.startswith("/docs/fixture/") for stripped in code_owner_lines
    )
    for stripped in code_owner_lines:
        if stripped.startswith(exclusive_prefixes):
            continue
        for handle in pool:
            assert handle in stripped, (handle, stripped)
        assert "@huajinyao" not in stripped, stripped
    agents = (root / "AGENTS.md").read_text(encoding="utf-8")
    assert "approval pool" in agents
    assert "any ONE APPROVED review" in agents
    for handle in pool:
        assert handle in agents
    assert "not a code owner" in agents
    assert "sole formal PR approver" not in agents
    assert "module:integration" in agents
    assert "exclusive code owner" in agents
    assert "M3 (@chenfanaichifan)" in agents
    assert "designated independent alternate" in agents
    assert "author-conditional" in agents
    assert "governance control-plane" in " ".join(agents.split())
    assert "check_governance_approvals.py" in agents
    assert "tests/fixture/" in agents
    ownership = (root / "docs" / "plan" / "01-team-ownership.md").read_text(
        encoding="utf-8")
    assert "Amendment 2026-12-15" in ownership
    assert "Amendment 2026-12-17" in ownership
    assert "primary exclusive code owner" in ownership
    assert "author-conditional" in ownership
    assert "designated independent alternate" in ownership
    assert "governance control-plane" in ownership
    assert "tests/fixture/" in ownership
    assert "Approval pool" in ownership
    assert "Any ONE APPROVED review" in ownership
    assert "not** a code owner" in ownership
    assert "require_code_owner_review" in ownership
    assert "sole formal PR approver" not in ownership
    modules = (root / "modules.json").read_text(encoding="utf-8")
    assert "approval pool" in modules
    assert "any ONE APPROVED review" in modules
    assert "author-conditional" in modules
    assert "governance control-plane" in modules
    assert "check_governance_approvals.py" in modules
    assert "tests/fixture/" in modules
    assert "for any content" not in modules
    assert "sole formal PR approver" not in modules
