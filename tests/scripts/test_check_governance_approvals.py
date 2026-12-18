"""Tests for the author-conditional M3/M1 governance approval check (#348)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.check_governance_approvals import (
    M1_LOGIN,
    M3_LOGIN,
    check_pull_request,
    effective_review_states,
    exclusive_changed_files,
    governance_errors,
    main,
    required_approver,
)

HEAD = "a" * 40
OLD = "b" * 40
EXCLUSIVE = "pipeline/verify/verifier.py"
M3 = M3_LOGIN
M1 = M1_LOGIN


def _review(
    login: str,
    state: str,
    commit: str = HEAD,
    at: str = "2026-12-18T00:00:00Z",
    review_id: int = 1,
) -> dict:
    return {
        "id": review_id,
        "user": {"login": login},
        "state": state,
        "commit_id": commit,
        "submitted_at": at,
    }


def _event(
    tmp_path: Path,
    *,
    number: int = 350,
    author: str = "huajinyao",
    head: str = HEAD,
) -> str:
    path = tmp_path / "event.json"
    path.write_text(
        json.dumps(
            {
                "pull_request": {
                    "number": number,
                    "user": {"login": author},
                    "head": {"sha": head},
                    "base": {"sha": "c" * 40},
                }
            }
        ),
        encoding="utf-8",
    )
    return str(path)


def _review_event(
    tmp_path: Path,
    *,
    action: str,
    author: str = "huajinyao",
    head: str = HEAD,
    review_state: str = "APPROVED",
    review_user: str = M3,
    review_commit: str = HEAD,
    number: int = 350,
) -> str:
    path = tmp_path / ("review-" + action + ".json")
    path.write_text(
        json.dumps(
            {
                "action": action,
                "review": {
                    "id": 9001,
                    "user": {"login": review_user},
                    "state": review_state,
                    "commit_id": review_commit,
                    "submitted_at": "2026-12-18T02:00:00Z",
                },
                "pull_request": {
                    "number": number,
                    "user": {"login": author},
                    "head": {"sha": head},
                    "base": {"sha": "c" * 40},
                },
            }
        ),
        encoding="utf-8",
    )
    return str(path)


def test_exclusive_paths_and_docs_fixture_exception() -> None:
    assert exclusive_changed_files(
        [
            "pipeline/verify/verifier.py",
            "tests/verify/test_x.py",
            "guest/runner.py",
            "tests/guest/test_y.py",
            "fixtures/a/contract.json",
            "tests/fixture/test_z.py",
            "docs/fixture/README.md",
            "pipeline/analyze/elf.py",
        ]
    ) == [
        "fixtures/a/contract.json",
        "guest/runner.py",
        "pipeline/verify/verifier.py",
        "tests/fixture/test_z.py",
        "tests/guest/test_y.py",
        "tests/verify/test_x.py",
    ]


def test_required_approver_is_conditional_on_author() -> None:
    assert required_approver(M3) == M1
    assert required_approver("huajinyao") == M3
    assert required_approver("hxw64") == M3
    assert required_approver("lyz200807") == M3
    assert required_approver(M1) == M3


def test_effective_review_states_ignore_comments_and_keep_latest() -> None:
    states = effective_review_states(
        [
            _review(M3, "APPROVED", HEAD, "2026-12-18T00:00:00Z", 1),
            _review(M3, "COMMENTED", HEAD, "2026-12-18T01:00:00Z", 2),
            _review(M1, "APPROVED", OLD, "2026-12-17T00:00:00Z", 3),
            _review(M1, "DISMISSED", OLD, "2026-12-17T01:00:00Z", 4),
        ]
    )
    assert states[M3] == ("APPROVED", HEAD)
    assert states[M1] == ("DISMISSED", OLD)


def test_ordinary_paths_need_no_exclusive_approval() -> None:
    assert governance_errors(
        author_login="huajinyao",
        head_sha=HEAD,
        files=["docs/interfaces/capability-attestation-v1.md"],
        reviews=[],
    ) == []


def test_non_m3_author_requires_m3_approval_on_current_head() -> None:
    assert governance_errors(
        author_login="huajinyao",
        head_sha=HEAD,
        files=[EXCLUSIVE],
        reviews=[_review(M3, "APPROVED")],
    ) == []
    errors = governance_errors(
        author_login="huajinyao",
        head_sha=HEAD,
        files=[EXCLUSIVE],
        reviews=[_review(M1, "APPROVED")],
    )
    assert any("m3_primary_code_owner" in error for error in errors)


def test_stale_or_dismissed_approval_is_not_reused() -> None:
    stale = governance_errors(
        author_login="huajinyao",
        head_sha=HEAD,
        files=[EXCLUSIVE],
        reviews=[_review(M3, "APPROVED", OLD)],
    )
    assert stale
    dismissed = governance_errors(
        author_login="huajinyao",
        head_sha=HEAD,
        files=[EXCLUSIVE],
        reviews=[
            _review(M3, "APPROVED", HEAD, "2026-12-18T00:00:00Z", 1),
            _review(M3, "DISMISSED", HEAD, "2026-12-18T01:00:00Z", 2),
        ],
    )
    assert dismissed


def test_m3_author_requires_m1_alternate_and_cannot_self_approve() -> None:
    assert governance_errors(
        author_login=M3,
        head_sha=HEAD,
        files=[EXCLUSIVE],
        reviews=[_review(M1, "APPROVED")],
    ) == []
    self_approval = governance_errors(
        author_login=M3,
        head_sha=HEAD,
        files=[EXCLUSIVE],
        reviews=[_review(M3, "APPROVED")],
    )
    assert self_approval
    errors = governance_errors(
        author_login=M3,
        head_sha=HEAD,
        files=[EXCLUSIVE],
        reviews=[_review("hxw64", "APPROVED"), _review("lyz200807", "APPROVED")],
    )
    assert any("m1_alternate_for_m3_author" in error for error in errors)


def test_m1_is_alternate_only_for_m3_authored_prs() -> None:
    errors = governance_errors(
        author_login=M1,
        head_sha=HEAD,
        files=[EXCLUSIVE],
        reviews=[_review(M1, "APPROVED")],
    )
    assert errors
    assert governance_errors(
        author_login=M1,
        head_sha=HEAD,
        files=[EXCLUSIVE],
        reviews=[_review(M3, "APPROVED")],
    ) == []


def test_docs_fixture_is_not_exclusive() -> None:
    assert governance_errors(
        author_login="huajinyao",
        head_sha=HEAD,
        files=["docs/fixture/README.md"],
        reviews=[],
    ) == []


def test_check_pull_request_fetches_files_and_reviews(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    event = _event(tmp_path)
    calls: list[str] = []

    def fake_paginate(url: str, token: str) -> list[dict]:
        calls.append(url)
        assert token == "test-token"
        if url.endswith("/files"):
            return [{"filename": EXCLUSIVE}]
        if url.endswith("/reviews"):
            return [_review(M3, "APPROVED")]
        raise AssertionError(url)

    monkeypatch.setattr("scripts.check_governance_approvals._paginate", fake_paginate)
    monkeypatch.setattr(
        "scripts.check_governance_approvals._api_get",
        lambda url, token: {
            "user": {"login": "huajinyao"},
            "head": {"sha": HEAD},
        },
    )
    errors = check_pull_request(event, token="test-token", repo="o/r")
    assert errors == []
    assert any(url.endswith("/files") for url in calls)
    assert any(url.endswith("/reviews") for url in calls)


def test_check_pull_request_fails_closed_on_event_or_api_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert check_pull_request(str(tmp_path / "missing.json"), token="t", repo="o/r")
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert check_pull_request(str(bad), token="t", repo="o/r") == [
        "event_missing_pull_request_context"
    ]
    event = _event(tmp_path)

    def fail_paginate(url: str, token: str) -> list[dict]:
        raise OSError("network down")

    monkeypatch.setattr(
        "scripts.check_governance_approvals._api_get",
        lambda url, token: {
            "user": {"login": "huajinyao"},
            "head": {"sha": HEAD},
        },
    )
    monkeypatch.setattr("scripts.check_governance_approvals._paginate", fail_paginate)
    assert check_pull_request(event, token="t", repo="o/r") == [
        "github_api_error:OSError"
    ]

    def fail_metadata(url: str, token: str) -> dict:
        raise OSError("metadata unavailable")

    monkeypatch.setattr("scripts.check_governance_approvals._api_get", fail_metadata)
    assert check_pull_request(event, token="t", repo="o/r") == [
        "github_api_error:OSError"
    ]


def test_main_fails_closed_without_ci_context(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    assert main([]) == 2


def _run_review_event(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    action: str,
    author: str = "huajinyao",
    head: str = HEAD,
    reviews: list[dict],
    files: list[dict] | None = None,
    api_author: str | None = None,
    api_head: str | None = None,
) -> int:
    event = _review_event(
        tmp_path,
        action=action,
        author=author,
        head=head,
        review_state=reviews[-1]["state"] if reviews else "COMMENTED",
        review_user=reviews[-1]["user"]["login"] if reviews else "someone",
        review_commit=reviews[-1]["commit_id"] if reviews else head,
    )

    def fake_paginate(url: str, token: str) -> list[dict]:
        if url.endswith("/files"):
            return files if files is not None else [{"filename": EXCLUSIVE}]
        if url.endswith("/reviews"):
            return reviews
        raise AssertionError(url)

    def fake_api_get(url: str, token: str) -> dict:
        return {
            "user": {"login": api_author if api_author is not None else author},
            "head": {"sha": api_head if api_head is not None else head},
        }

    monkeypatch.setattr("scripts.check_governance_approvals._paginate", fake_paginate)
    monkeypatch.setattr("scripts.check_governance_approvals._api_get", fake_api_get)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_EVENT_PATH", event)
    return main(["--event-path", event])


def test_review_event_approved_restores_required_modules_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _run_review_event(
        tmp_path,
        monkeypatch,
        action="submitted",
        reviews=[_review(M3, "APPROVED")],
    )
    assert result == 0


def test_review_event_dismissed_rejects_merge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _run_review_event(
        tmp_path,
        monkeypatch,
        action="dismissed",
        reviews=[
            _review(M3, "APPROVED", HEAD, "2026-12-18T00:00:00Z", 1),
            _review(M3, "DISMISSED", HEAD, "2026-12-18T00:01:00Z", 2),
        ],
    )
    assert result == 1


def test_review_event_after_head_update_rejects_old_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    new_head = "d" * 40
    event = _review_event(
        tmp_path,
        action="submitted",
        head=new_head,
        review_state="APPROVED",
        review_user=M3,
        review_commit=OLD,
    )

    def fake_paginate(url: str, token: str) -> list[dict]:
        if url.endswith("/files"):
            return [{"filename": EXCLUSIVE}]
        if url.endswith("/reviews"):
            return [_review(M3, "APPROVED", OLD)]
        raise AssertionError(url)

    monkeypatch.setattr("scripts.check_governance_approvals._paginate", fake_paginate)
    monkeypatch.setattr(
        "scripts.check_governance_approvals._api_get",
        lambda url, token: {
            "user": {"login": "huajinyao"},
            "head": {"sha": new_head},
        },
    )
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_EVENT_PATH", event)
    assert main(["--event-path", event]) == 1

    # API current head wins over a stale event payload in the other direction:
    # event still says OLD, API says current HEAD, and current-head approval passes.
    assert (
        _run_review_event(
            tmp_path,
            monkeypatch,
            action="submitted",
            head=OLD,
            reviews=[_review(M3, "APPROVED", HEAD)],
            api_head=HEAD,
        )
        == 0
    )
    # True review-event race: event snapshot says OLD, GitHub current head is
    # HEAD, and the only approval is bound to OLD. Must fail closed.
    assert (
        _run_review_event(
            tmp_path,
            monkeypatch,
            action="submitted",
            head=OLD,
            reviews=[_review(M3, "APPROVED", OLD)],
            api_head=HEAD,
        )
        == 1
    )


def test_head_changes_between_metadata_reads_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    event = _event(tmp_path)
    newer_head = "e" * 40
    calls = {"metadata": 0}

    def fake_api_get(url: str, token: str) -> dict:
        calls["metadata"] += 1
        return {
            "user": {"login": "huajinyao"},
            "head": {"sha": HEAD if calls["metadata"] == 1 else newer_head},
        }

    def fake_paginate(url: str, token: str) -> list[dict]:
        if url.endswith("/files"):
            return [{"filename": EXCLUSIVE}]
        if url.endswith("/reviews"):
            return [_review(M3, "APPROVED", HEAD)]
        raise AssertionError(url)

    monkeypatch.setattr("scripts.check_governance_approvals._api_get", fake_api_get)
    monkeypatch.setattr("scripts.check_governance_approvals._paginate", fake_paginate)
    assert check_pull_request(event, token="t", repo="o/r") == [
        "pull_request_head_changed_during_check"
    ]
    assert calls["metadata"] == 2


def test_review_event_m3_author_requires_m1_alternate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert (
        _run_review_event(
            tmp_path,
            monkeypatch,
            action="submitted",
            author=M3,
            reviews=[_review(M1, "APPROVED")],
        )
        == 0
    )
    assert (
        _run_review_event(
            tmp_path,
            monkeypatch,
            action="submitted",
            author=M3,
            reviews=[_review(M3, "APPROVED")],
        )
        == 1
    )


def test_ci_workflow_reruns_modules_on_review_events() -> None:
    workflow = (Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    )
    assert "pull_request_review:" in workflow
    assert "types: [submitted, edited, dismissed]" in workflow
    assert "github.event_name == 'pull_request_review'" in workflow
    assert "if: github.event_name != 'pull_request_review'" in workflow
    assert "test (skipped on review)" in workflow
    assert "ci-${{ github.workflow }}-${{ github.ref }}-${{ github.event_name }}" in workflow
    assert "env:" in workflow and "GITHUB_TOKEN: $" + "{{ github.token }}" in workflow
    assert "BASE_SHA: $" + "{{ github.event.pull_request.base.sha }}" in workflow
    assert "git cat-file -e" in workflow
    assert "base_check_governance_approvals.py" in workflow
    assert "scripts/check_governance_approvals.py" in workflow
    assert "bootstrap_trust_exception=manual_M3_review_required" in workflow


GOVERNANCE_PATHS = (
    ".github/CODEOWNERS",
    ".github/workflows/ci.yml",
    "scripts/check_governance_approvals.py",
    "tests/scripts/test_check_governance_approvals.py",
)


def test_governance_control_plane_paths_require_exclusive_approval() -> None:
    for path in GOVERNANCE_PATHS:
        assert exclusive_changed_files([path]) == [path]
        assert governance_errors(
            author_login="huajinyao",
            head_sha=HEAD,
            files=[path],
            reviews=[],
        )
        assert governance_errors(
            author_login="huajinyao",
            head_sha=HEAD,
            files=[path],
            reviews=[_review("hxw64", "APPROVED"), _review("lyz200807", "APPROVED")],
        )
        assert governance_errors(
            author_login="huajinyao",
            head_sha=HEAD,
            files=[path],
            reviews=[_review(M3, "APPROVED")],
        ) == []
        assert governance_errors(
            author_login=M3,
            head_sha=HEAD,
            files=[path],
            reviews=[_review(M3, "APPROVED")],
        )
        assert governance_errors(
            author_login=M3,
            head_sha=HEAD,
            files=[path],
            reviews=[_review(M1, "APPROVED")],
        ) == []


def test_codeowners_protects_governance_control_plane() -> None:
    owners = (
        Path(__file__).resolve().parents[2] / ".github" / "CODEOWNERS"
    ).read_text(encoding="utf-8")
    lines = [
        line.strip()
        for line in owners.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    for path in (
        "/.github/CODEOWNERS",
        "/.github/workflows/",
        "/scripts/check_governance_approvals.py",
        "/tests/scripts/test_check_governance_approvals.py",
    ):
        matching = [line for line in lines if line.startswith(path)]
        assert matching, path
        assert matching[0].split()[1:] == ["@" + M3, "@" + M1], path
