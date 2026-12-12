"""Tests for the candidate search/ranking prototype."""

from __future__ import annotations

from pathlib import Path

from scripts.search_candidates import search_candidates

ROOT = Path(__file__).resolve().parents[2]


def test_null_fixture_selects_the_proved_null_guard() -> None:
    report = search_candidates(ROOT / "fixtures" / "null-deref-01")
    assert report["selected"] == "null_guard"
    assert report["candidates"][0]["formal_status"] == "proved"
    unsafe = next(row for row in report["candidates"] if row["name"] == "unsafe_accept")
    assert unsafe["formal_status"] == "unsupported"
    assert unsafe["score"] < report["candidates"][0]["score"]


def test_heap_fixture_selects_a_proved_scan() -> None:
    report = search_candidates(ROOT / "fixtures" / "heap-overflow-01")
    assert report["selected"] == "scan_guard"
    assert report["selected_certificate_sha256"]


def test_ranking_is_deterministic() -> None:
    first = search_candidates(ROOT / "fixtures" / "over-read-01")
    second = search_candidates(ROOT / "fixtures" / "over-read-01")
    assert [row["name"] for row in first["candidates"]] == [
        row["name"] for row in second["candidates"]
    ]
    assert first["selected_certificate_sha256"] == second["selected_certificate_sha256"]
