"""Read-only GitHub interface for the console (gui module).

The network call is delegated to scripts/github_interface.py through a
subprocess, so the GUI data layer itself stays network-free (the boundary test
tests/app/test_read_only_boundary.py). The token lives in one host process (the
BINARYREPAIR_GITHUB_TOKEN environment variable or the gitignored
var/github.token file) and is never returned to the browser: only a masked
status crosses the API boundary.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "github_interface.py"
TIMEOUT_S = 30


class GitHubError(ValueError):
    """A GitHub call failed; carries a stable code and a short detail."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


def _run(args: list[str]) -> Any:
    try:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            timeout=TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GitHubError("network", str(error)[:200]) from error
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise GitHubError("network" if "network:" in detail else "github_failed", detail[:200])
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as error:
        raise GitHubError("bad_payload", str(error)[:120]) from error


def status() -> dict[str, Any]:
    """Connection status for the console; only a masked token is returned."""
    return _run(["status"])


def repo_info() -> dict[str, Any]:
    """Read-only repository identity and counters."""
    return _run(["repo"])


def commits(limit: int = 10) -> list[dict[str, Any]]:
    """Recent commits on the default branch."""
    return _run(["commits", "--limit", str(limit)])


def pulls(state: str = "open") -> list[dict[str, Any]]:
    """Recent pull-request rows; state is open, closed or all."""
    return _run(["pulls", "--state", state])


def publish_evolve(
    title: str,
    body: str,
    file_path: str,
    report: str,
    branch: str | None = None,
    revision: int | None = None,
) -> dict[str, Any]:
    """The single guarded write action: open a pull request with an evolve report.

    The report body is written to a private temporary file and passed to the
    script; the token never crosses this boundary. Publish is idempotent per
    ledger revision: the branch name is deterministic and an existing open PR is
    reused with created=False.
    """
    import tempfile

    handle = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8")
    try:
        handle.write(report)
        handle.close()
        args = [
            "publish-evolve",
            "--title",
            title,
            "--body",
            body,
            "--file-path",
            file_path,
            "--file-content-file",
            handle.name,
        ]
        if revision is not None:
            args.extend(["--revision", str(revision)])
        if branch:
            args.extend(["--branch", branch])
        return _run(args)
    finally:
        try:
            Path(handle.name).unlink()
        except OSError:
            pass
