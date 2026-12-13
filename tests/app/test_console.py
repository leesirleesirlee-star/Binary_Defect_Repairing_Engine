"""GUI close-out (issue #144): the deleted console surface and the remaining honesty invariants."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import backend as backend_mod
from app.main import app


def _client() -> TestClient:
    client = TestClient(app)
    client.get("/api/session")
    return client


def test_console_page_is_gone() -> None:
    # The standalone console was deleted; the route must 404 so it cannot
    # quietly come back without a route.
    assert TestClient(app).get("/console").status_code == 404


def test_chat_surface_never_links_the_deleted_console() -> None:
    html = _client().get("/ui/chat/").text
    assert "/console" not in html


def test_intake_and_verdict_rendering_are_honest() -> None:
    # The guided intake never fabricates a verdict word; the verifier is the
    # only writer. not_run / unverified are rendered verbatim as not-run /
    # failed, never relabelled as success.
    app_text = open("app/static/ui/chat/chat-app.mjs", encoding="utf-8").read()
    view_text = open("app/static/ui/chat/chat-view.mjs", encoding="utf-8").read()
    workspace_text = open("app/static/ui/chat/chat-workspace.mjs", encoding="utf-8").read()
    assert "verdict-word" not in app_text
    for word in ("verified_against_stated_criteria", "unverified", "not_run"):
        assert ("textContent = '" + word) not in app_text
    # unverified is part of the rejected list; not_run renders as a slash icon.
    assert "'unverified'" in view_text
    assert "'not_run'" in workspace_text


def test_backend_list_returns_github_linux_and_placeholders() -> None:
    data = _client().get("/api/backend/list").json()
    ids = [b["id"] for b in data["backends"]]
    assert ids == ["github-linux", "managed-sandbox", "private-sandbox"]
    implemented = {b["id"]: b["implemented"] for b in data["backends"]}
    assert implemented["github-linux"] is True
    assert implemented["managed-sandbox"] is False
    assert implemented["private-sandbox"] is False
    assert data["default"] == "github-linux"


def test_backend_ensure_supported_rejects_placeholders() -> None:
    assert backend_mod.ensure_supported("github-linux") == "github-linux"
    with pytest.raises(NotImplementedError):
        backend_mod.ensure_supported("managed-sandbox")
    with pytest.raises(ValueError):
        backend_mod.ensure_supported("not-a-backend")
