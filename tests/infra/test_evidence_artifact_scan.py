"""Artifact hygiene: no local home paths or token material in current evidence/generators.

The historical 2026-12-24 and 2026-12-24-current packages are preserved unchanged
and are not modified; the current 2026-12-25 refresh package and the audit
generators must stay free of local credential/home paths and token-like strings.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CURRENT = ROOT / "docs/evidence/github-pr-state/2026-12-25"
HISTORICAL = (
    ROOT / "docs/evidence/github-pr-state/2026-12-24",
    ROOT / "docs/evidence/github-pr-state/2026-12-24-current",
)
SCRIPTS = ROOT / "scripts/audit"
SHARED_INIT = '"""Read-only P0 audit tooling (module:infra)."""'

FORBIDDEN_PATTERNS = [
    re.compile(r"/Users/[A-Za-z0-9._-]+"),
    re.compile(r"/home/[A-Za-z0-9._-]+"),
    re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
    re.compile(r"huageorge", re.IGNORECASE),
    re.compile(r"dsh-github", re.IGNORECASE),
    re.compile(r"\.config/"),
    re.compile(r"var/github\.token"),
    re.compile(r"\.netrc"),
    re.compile(r"/private/var/"),
    re.compile(r"/var/folders/"),
    re.compile(r"/tmp/[A-Za-z0-9._-]+"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9_.-]{20,}"),
    re.compile(r"token\s*[:=]\s*[\"']?[A-Za-z0-9_-]{20,}", re.IGNORECASE),
]

EVIDENCE_FILES = {
    "audit.md",
    "github-pr-state-audit.json",
    "pr-dag.json",
    "pr-dag.md",
    "repo-hygiene-audit.json",
    "evidence-manifest.json",
    "SHA256SUMS",
}


def _iter_text_files(base: Path) -> list[tuple[Path, str]]:
    return [
        (path, path.read_text(encoding="utf-8", errors="replace"))
        for path in sorted(base.rglob("*"))
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix not in (".pyc", ".pyo")
    ]


def _assert_clean(files: list[tuple[Path, str]]) -> None:
    assert files, "expected at least one file to scan"
    for path, text in files:
        for pattern in FORBIDDEN_PATTERNS:
            match = pattern.search(text)
            assert match is None, (
                f"{path}: forbidden pattern {pattern.pattern!r} matched {match.group(0)!r}"
            )


def test_current_evidence_contains_no_local_home_or_token_patterns() -> None:
    assert CURRENT.is_dir(), "current refresh evidence dir must exist"
    files = _iter_text_files(CURRENT)
    assert EVIDENCE_FILES <= {path.name for path, _ in files}
    _assert_clean(files)


def test_generator_sources_contain_no_local_home_or_token_patterns() -> None:
    files = _iter_text_files(SCRIPTS)
    scripts = {path.name for path, _ in files}
    assert {"github_pr_state_audit.py", "pr_dag.py", "repo_hygiene_auditor.py"} <= scripts
    _assert_clean(files)


def test_shared_audit_package_init_matches_unified_content() -> None:
    init = (SCRIPTS / "__init__.py").read_text(encoding="utf-8")
    assert init == SHARED_INIT + "\n"
    assert init.encode("utf-8") == b'"""Read-only P0 audit tooling (module:infra)."""\n'


def test_current_audit_documents_refresh_features_and_generic_token_env() -> None:
    text = (CURRENT / "audit.md").read_text(encoding="utf-8")
    for needle in (
        "collector_cutoff_at",
        "snapshot_is_point_in_time",
        "post_snapshot_changes_unknown",
        "self-head",
        "pre-push",
        "chase its own PR's commit SHA",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "no local credential path",
        "Batch2A",
        "open issues",
        "merged",
        "closed-unmerged",
        "skipped",
        "INCOMPLETE",
        "current-head",
        "old-head",
        "comment",
    ):
        assert needle in text, f"current audit.md must document {needle!r}"
    # #465's own head is documented as recorded pre-push/cutoff.
    assert "#465" in text
    assert "returned at the cutoff" in text
    # D-03 registration/status fields remain documented.
    for needle in (
        "d03_marker_present",
        "d03_register_entry_present",
        "d03_registration_source",
        "d03_status_source",
        "d03_last_confirmed_at",
        "d03_revocation_status",
        "d03_early_return_status",
    ):
        assert needle in text, f"current audit.md must document {needle!r}"
    for forbidden in ("/Users/", "dsh-github", "huageorge", ".config/"):
        assert forbidden not in text
    # The token description is generic env-only, not a local credential path.
    assert "operator token is supplied only through" in text
    assert "read from `/" not in text


def test_historical_packages_are_preserved() -> None:
    for base in HISTORICAL:
        assert base.is_dir(), f"historical evidence dir must be preserved: {base.name}"
        assert EVIDENCE_FILES <= {path.name for path in base.iterdir()}
    # 2026-12-24-current was the prior clean refresh; it must stay scan-clean too.
    _assert_clean(_iter_text_files(HISTORICAL[1]))
