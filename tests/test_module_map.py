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
    # contract/infra are implemented by M2 (@huajinyao) under the owner's
    # direction; M1 seat is temporarily absent.
    contract = match_path("schemas/RepairJobV1.schema.json", REGISTRY)
    assert contract is not None and contract.owner == "@huajinyao"
    infra = match_path("AGENTS.md", REGISTRY)
    assert infra is not None and infra.owner == "@huajinyao"
    # M3 (@chenfanaichifan) is the sole formal approver and a code owner on
    # every path; M1/M4/M5 are no longer listed as review gates.
    owners = (root / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    code_owner_lines = [
        line.strip() for line in owners.splitlines()
        if line.strip() and not line.strip().startswith("#")]
    assert code_owner_lines
    for stripped in code_owner_lines:
        assert "@chenfanaichifan" in stripped, stripped
        for handle in ("@huajinyao", "@leesirleesirlee-star",
                       "@hxw64", "@lyz200807"):
            assert handle not in stripped, handle
    agents = (root / "AGENTS.md").read_text(encoding="utf-8")
    assert "sole formal PR approver" in agents
    assert "@chenfanaichifan" in agents
    assert "only" in agents and "code owner" in agents
    assert "not a code owner" in agents
    assert "M1 seat is temporarily absent" in agents
    assert "module:integration" in agents
    ownership = (root / "docs" / "plan" / "01-team-ownership.md").read_text(
        encoding="utf-8")
    assert "Amendment 2026-12-15" in ownership
    assert "sole formal PR approver" in ownership
    assert "only code" in ownership and "not** a code owner" in ownership
    assert "require_code_owner_review" in ownership

