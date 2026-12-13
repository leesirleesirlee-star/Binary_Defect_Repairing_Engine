"""Tests for the P2 risk-note critic (issue #122)."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

from pipeline.ai.risk_note import RISK_NOTE_LABEL, critic_model, write_risk_note

ROOT = Path(__file__).resolve().parents[2]


def test_critic_model_differs_from_the_author() -> None:
    assert critic_model("deepseek-v4-pro") == "deepseek-flash"
    assert critic_model("deepseek-flash") == "deepseek-v4-pro"


def test_write_risk_note_labels_the_note_untrusted() -> None:
    with mock.patch("pipeline.ai.risk_note.call_chat") as call:
        call.return_value = {"choices": [{"message": {"content": "watch the size"}}]}
        result = write_risk_note(
            {"guard": {"language": "asm"}}, api_key="x", model="deepseek-flash"
        )
    assert result["label"] == RISK_NOTE_LABEL
    assert result["note"] == "watch the size"
    assert result["model"] == "deepseek-flash"


def test_write_risk_note_handles_malformed_response() -> None:
    with mock.patch("pipeline.ai.risk_note.call_chat") as call:
        call.return_value = {"unexpected": True}
        result = write_risk_note({}, api_key="x", model="deepseek-flash")
    assert result["note"] is None
    assert result["label"] == RISK_NOTE_LABEL


def test_verdict_path_never_reads_the_risk_note() -> None:
    verify_dir = ROOT / "pipeline" / "verify"
    for path in verify_dir.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "risk_note" not in text, f"{path} references risk_note"
        assert "write_risk_note" not in text, f"{path} references write_risk_note"
