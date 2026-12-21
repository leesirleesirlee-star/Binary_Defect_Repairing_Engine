"""GitHub integration (issue #144 follow-up): read-only interface and masking.

The app wrapper is a subprocess delegate, so these tests mock github._run (the
subprocess boundary); no test contacts api.github.com.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app import evolve, github
from app.main import app


def _client() -> TestClient:
    client = TestClient(app)
    csrf = client.get("/api/session").json()["csrf_token"]
    client.headers.update({"x-csrf-token": csrf})
    return client


def test_status_passes_through_the_masked_token(monkeypatch) -> None:
    monkeypatch.setattr(
        github, "_run", lambda args: {"configured": True, "repo": "o/r", "token": "****1234"}
    )
    status = github.status()
    assert status["configured"] is True
    assert status["token"] == "****1234"


def test_repo_info_passes_through(monkeypatch) -> None:
    monkeypatch.setattr(github, "_run", lambda args: {"full_name": "o/r", "default_branch": "main"})
    assert github.repo_info()["full_name"] == "o/r"


def test_commits_passes_the_limit(monkeypatch) -> None:
    seen: dict[str, list[str]] = {}

    def fake(args: list[str]) -> list[dict]:
        seen["args"] = args
        return [{"sha": "abc"}]

    monkeypatch.setattr(github, "_run", fake)
    assert github.commits(3) == [{"sha": "abc"}]
    assert seen["args"] == ["commits", "--limit", "3"]


def test_pulls_passes_the_state(monkeypatch) -> None:
    seen: dict[str, list[str]] = {}

    def fake(args: list[str]) -> list[dict]:
        seen["args"] = args
        return []

    monkeypatch.setattr(github, "_run", fake)
    github.pulls("closed")
    assert seen["args"] == ["pulls", "--state", "closed"]


def test_run_maps_a_network_failure(monkeypatch) -> None:
    class Proc:
        returncode = 1
        stdout = ""
        stderr = "network: offline"

    monkeypatch.setattr(github.subprocess, "run", lambda *a, **k: Proc())
    try:
        github.commits(1)
    except github.GitHubError as error:
        assert error.code == "network"
    else:
        raise AssertionError("expected GitHubError")


def test_status_route_never_leaks_the_token(monkeypatch) -> None:
    monkeypatch.setattr(
        github, "_run", lambda args: {"configured": True, "repo": "o/r", "token": "****1234"}
    )
    response = _client().get("/api/github/status")
    assert response.status_code == 200
    assert "ghp_" not in response.text


def test_repo_route_returns_repo(monkeypatch) -> None:
    monkeypatch.setattr(github, "_run", lambda args: {"full_name": "o/r", "default_branch": "main"})
    response = _client().get("/api/github/repo")
    assert response.status_code == 200
    assert response.json()["full_name"] == "o/r"


def test_route_reports_errors(monkeypatch) -> None:
    def boom(args: list[str]) -> None:
        raise github.GitHubError("network", "offline")

    monkeypatch.setattr(github, "_run", boom)
    response = _client().get("/api/github/repo")
    assert response.status_code == 502
    assert response.json()["detail"]["code"] == "network"


def test_routes_require_a_session() -> None:
    assert TestClient(app).get("/api/github/status").status_code == 401


def test_publish_evolve_delegates_to_the_cli(monkeypatch) -> None:
    seen: dict[str, list[str]] = {}

    def fake(args: list[str]) -> dict:
        seen["args"] = args
        return {"number": 7, "html_url": "u", "branch": "b", "created": True}

    monkeypatch.setattr(github, "_run", fake)
    result = github.publish_evolve("t", "b", "docs/x.md", "# report", revision=3)
    assert result["created"] is True
    assert "--revision" in seen["args"]
    assert "3" in seen["args"]


def test_evolve_publish_route_creates_a_pull_request(monkeypatch) -> None:
    monkeypatch.setattr(
        evolve,
        "status",
        lambda: {
            "available": True,
            "ledger_id": "x",
            "revision": 1,
            "active_skills": 1,
            "retired_skills": 0,
            "routes": 0,
            "wired": False,
            "history_rows": [],
        },
    )
    monkeypatch.setattr(
        github,
        "publish_evolve",
        lambda **kwargs: {"number": 9, "html_url": "https://example.invalid/pull/9"},
    )
    response = _client().post("/api/evolve/publish")
    assert response.status_code == 200
    assert response.json()["number"] == 9


def test_evolve_publish_route_refuses_a_missing_ledger(monkeypatch) -> None:
    monkeypatch.setattr(evolve, "status", lambda: {"available": False})
    response = _client().post("/api/evolve/publish")
    assert response.status_code == 409


def test_publish_refusal_surfaces_a_clean_502(monkeypatch) -> None:
    def boom(args: list[str]) -> None:
        raise github.GitHubError("github_failed", "http_401: Bad credentials")

    monkeypatch.setattr(github, "_run", boom)
    monkeypatch.setattr(
        evolve,
        "status",
        lambda: {
            "available": True,
            "ledger_id": "x",
            "revision": 1,
            "active_skills": 1,
            "retired_skills": 0,
            "routes": 0,
            "wired": False,
            "history_rows": [],
        },
    )
    response = _client().post("/api/evolve/publish")
    assert response.status_code == 502
    assert response.json()["detail"]["code"] == "github_failed"
