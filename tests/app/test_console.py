"""Autonomous repair console (issue #144): route, frozen vocabulary and honesty."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.console import (
    FIVE_STAGES,
    SIX_WORD_VERDICTS,
    VERDICT_SCOPE_ZH,
    stage_status,
)
from app.main import app

FROZEN_VERDICT_VOCABULARY = (
    "verified_against_stated_criteria",
    "rejected",
    "unverified",
    "unsupported",
    "error",
    "not_run",
)


def _client() -> TestClient:
    client = TestClient(app)
    client.get("/api/session")
    return client


def test_console_page_is_served() -> None:
    response = _client().get("/console")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    for marker in ("三文件入口", "五阶段流水线", "裁决卡", "证据链", "专家 / 审计抽屉"):
        assert marker in response.text


def test_console_page_references_only_local_assets() -> None:
    html = _client().get("/console").text
    assert "http://" not in html
    assert "https://" not in html
    assert "https://cdn" not in html


def test_console_page_does_not_hardcode_a_success_label() -> None:
    html = _client().get("/console").text
    # The verdict word is initialised to an em-dash placeholder, never a verdict.
    assert '<div class="verdict-word" id="verdict-word" data-outcome="">—</div>' in html
    assert "verdict-word" in html


def test_console_meta_returns_the_frozen_six_word_vocabulary() -> None:
    meta = _client().get("/api/console/meta").json()
    assert tuple(meta["six_word_verdicts"]) == FROZEN_VERDICT_VOCABULARY
    assert tuple(SIX_WORD_VERDICTS) == FROZEN_VERDICT_VOCABULARY
    assert "not_run" in meta["six_word_verdicts"]


def test_console_meta_returns_five_stages_in_order() -> None:
    meta = _client().get("/api/console/meta").json()
    assert [stage["id"] for stage in meta["stages"]] == [
        "input_freeze",
        "router",
        "ai_author",
        "patch",
        "verify",
    ]
    assert [stage["id"] for stage in FIVE_STAGES] == [
        "input_freeze",
        "router",
        "ai_author",
        "patch",
        "verify",
    ]


def test_console_meta_carries_the_scope_statement() -> None:
    meta = _client().get("/api/console/meta").json()
    assert meta["verdict_scope_zh"] == VERDICT_SCOPE_ZH
    assert "不构成整程序正确性或安全性的证明" in meta["verdict_scope_zh"]


def test_stage_status_projects_completed_steps() -> None:
    steps = [
        {"step_id": "collect", "status": "completed"},
        {"step_id": "freeze", "status": "completed"},
        {"step_id": "analyze", "status": "completed"},
    ]
    result = stage_status(steps)
    assert result["input_freeze"] == "completed"
    assert result["router"] == "completed"


def test_stage_status_maps_in_progress() -> None:
    result = stage_status([{"step_id": "analyze", "status": "in_progress"}])
    assert result["router"] == "in_progress"


def test_stage_status_failed_wins_over_completed() -> None:
    steps = [
        {"step_id": "collect", "status": "completed"},
        {"step_id": "freeze", "status": "failed"},
    ]
    assert stage_status(steps)["input_freeze"] == "failed"


def test_stage_status_skipped_is_not_completed() -> None:
    result = stage_status([{"step_id": "audit", "status": "skipped"}])
    assert result["ai_author"] == "skipped"


def test_stage_status_never_invents_completed() -> None:
    # A stage with no observed steps stays pending, never completed.
    result = stage_status([])
    assert all(status == "pending" for status in result.values())


def test_stage_status_ignores_unmapped_steps() -> None:
    # decision and export fold into surrounding stages; they map to no stage.
    result = stage_status([
        {"step_id": "decision", "status": "completed"},
        {"step_id": "export", "status": "completed"},
    ])
    assert all(status == "pending" for status in result.values())


def test_console_module_parses_with_node() -> None:
    """A dead inline module must not pass HTTP + substring checks again."""
    import re
    import shutil
    import subprocess
    import tempfile
    from pathlib import Path

    html = _client().get("/console").text
    match = re.search(r'<script type="module">(.*?)</script>', html, re.S)
    assert match, "console page has no inline module"
    node = shutil.which("node")
    assert node, "node is required to parse the console module"
    handle = tempfile.NamedTemporaryFile("w", suffix=".mjs", delete=False, encoding="utf-8")
    try:
        handle.write(match.group(1))
        handle.close()
        proc = subprocess.run(
            [node, "--check", handle.name], capture_output=True, text=True, timeout=30
        )
    finally:
        Path(handle.name).unlink(missing_ok=True)
    assert proc.returncode == 0, proc.stderr


def test_console_never_writes_a_verdict_word_on_timeout() -> None:
    """The verifier is the only writer; a poll timeout is 'no verdict', not a word."""
    html = _client().get("/console").text
    assert "textContent = 'unverified'" not in html
    assert "尚无裁决（verdict=null" in html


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
    from app import backend as backend_mod

    assert backend_mod.ensure_supported("github-linux") == "github-linux"
    with pytest.raises(NotImplementedError):
        backend_mod.ensure_supported("managed-sandbox")
    with pytest.raises(ValueError):
        backend_mod.ensure_supported("not-a-backend")
