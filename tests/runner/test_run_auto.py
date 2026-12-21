"""Tests for the end-to-end autonomous demo (scripts/run_auto.py).

The tests run the host-side chain only (localise -> roles -> guard -> candidate
-> static verifier); the guest leg needs the disposable Lima VM and is skipped
unless RUN_LIMA_GUEST=1. No ELF is executed and no provider key is needed.
"""

from __future__ import annotations

import os
import sys
from argparse import Namespace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(ROOT / "scripts"))
import run_auto  # noqa: E402

EVIDENCE = ROOT / "docs" / "plan" / "evidence" / "auto-localise-2026-12-12"


def _args(fixture: str, out: Path, *, verify: str = "static") -> Namespace:
    return Namespace(
        fixture=str(ROOT / "fixtures" / fixture),
        crash_context=str(EVIDENCE / f"{fixture}.json"),
        planner="template",
        verify=verify,
        out=str(out),
        model="deepseek-chat",
        key_file=None,
        lima_vm=os.environ.get("AUTO_LIMA_VM", "binaryrepair"),
    )


def test_null_deref_crash_to_verified_candidate(tmp_path: Path) -> None:
    summary = run_auto.run(_args("null-deref-01", tmp_path / "out"))
    assert summary["status"] == "ok"
    assert summary["localisation"]["primary_call_site"] == "0x401432"
    assert summary["localisation"]["primary_target_symbol"] == "strcpy@plt"
    assert summary["roles"] == {"destination": "rdi", "source": "rsi"}
    assert summary["candidate_sha256"] == (
        "04115ddd8dfc8f6fbfdd13623c395d08a0263dfc6b7a70209f2726b234a65b83"
    )
    assert summary["fixture_unchanged"] is True
    assert summary["formal_status"] == "proved"
    assert summary["formal_certificate_sha256"]
    assert summary["static_criteria"]["V0-identity"] == "pass"
    assert summary["static_criteria"]["V1-structure"] == "pass"
    assert summary["static_criteria"]["V4-static-certificate"] == "pass"
    assert summary["static_criteria"]["V2-valid-behaviour"] == "not_run"
    assert summary["static_verdict"] == "unverified"


def test_over_read_crash_to_verified_candidate(tmp_path: Path) -> None:
    summary = run_auto.run(_args("over-read-01", tmp_path / "out"))
    assert summary["status"] == "ok"
    assert summary["localisation"]["primary_call_site"] == "0x40145e"
    assert summary["localisation"]["primary_target_symbol"] == "puts@plt"
    assert summary["roles"] == {"destination": "rdi"}
    assert summary["candidate_sha256"] == (
        "fe8ca73a91ad9117f6462c84d9331cf59e48f33e37594f74361c954d9a0ed816"
    )
    assert summary["static_criteria"]["V4-static-certificate"] == "pass"


def test_use_after_free_is_refused_as_unsupported(tmp_path: Path) -> None:
    summary = run_auto.run(_args("use-after-free-01", tmp_path / "out"))
    assert summary["status"] == "unsupported"
    assert "0x401469" in summary["unsupported_reason"]
    assert "0x401448" in summary["unsupported_reason"]


@pytest.mark.skipif(
    os.environ.get("RUN_LIMA_GUEST") != "1",
    reason="the guest leg needs the disposable Lima VM (RUN_LIMA_GUEST=1)",
)
def test_guest_leg_verifies_the_candidate(tmp_path: Path) -> None:
    summary = run_auto.run(_args("null-deref-01", tmp_path / "out", verify="guest"))
    assert summary["status"] == "ok"
    assert summary["guest_verdict"] == "verified_against_stated_criteria"
    assert summary["guest_criteria"]["V2-valid-behaviour"] == "pass"


def test_malformed_crash_context_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    args = _args("null-deref-01", tmp_path / "out")
    args.crash_context = str(bad)
    with pytest.raises(run_auto.LocaliseError):
        run_auto.run(args)
