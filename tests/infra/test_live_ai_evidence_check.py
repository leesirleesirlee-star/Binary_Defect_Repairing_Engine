"""Tests for the read-only live-AI saved-evidence checker (module:infra)."""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from scripts.audit import live_ai_evidence_check as check

ROOT = Path(__file__).resolve().parents[2]
LEGACY_AUDIT_RECORDS = (
    ROOT / "docs/plan/evidence/live-ai-2026-12-12/audit-records-3-runs.json"
)
SCRIPT = ROOT / "scripts/audit/live_ai_evidence_check.py"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical() -> dict[str, Any]:
    prompt = "system: audit only\nuser: return a plan"
    response = '{"schema_version": 3, "plan_id": "synthetic-plan"}'
    return {
        "schema_version": "ProviderEvidenceV1",
        "provider": "deepseek",
        "model_requested": "deepseek-chat",
        "model_returned": "deepseek-flash",
        "endpoint": "https://api.deepseek.com/chat/completions",
        "started_at": "2026-12-24T00:00:00Z",
        "finished_at": "2026-12-24T00:00:02Z",
        "request": {
            "request_id": "req_01HQ0000000000000000000000",
            "request_id_status": "available",
            "prompt_sha256": _sha(prompt),
            "prompt_text": prompt,
            "timeout_seconds": 120.0,
            "max_tokens": 4096,
            "temperature": 0.0,
        },
        "response": {
            "response_sha256": _sha(response),
            "text": response,
            "finish_reason": "stop",
            "created": "2026-12-24T00:00:01Z",
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        },
        "retry": {
            "attempts": 1,
            "max_attempts": 3,
            "retries": 0,
            "retryable": True,
            "retry_after_seconds": None,
            "attempt_history": [
                {"attempt": 1, "outcome": "success", "elapsed_seconds": 1.2}
            ],
        },
        "rate_limit": {
            "limited": False,
            "limit": 100,
            "remaining": 99,
            "reset_at": None,
            "retry_after_seconds": None,
        },
    }


def _write(tmp_path: Path, document: Any, name: str = "evidence.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _mutated(tmp_path: Path, mutator) -> tuple[dict[str, Any], dict[str, Any]]:
    document = _canonical()
    mutator(document)
    path = _write(tmp_path, document)
    return document, check.check_live_ai_evidence(path)


def _tree_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_complete_synthetic_evidence_is_ok_and_read_only(tmp_path: Path) -> None:
    document = _canonical()
    path = _write(tmp_path, document)
    before = _tree_hashes(tmp_path)
    result = check.check_live_ai_evidence(path)
    assert result["schema"] == "LiveAIEvidenceCheckV1"
    assert result["status"] == "OK"
    assert result["complete"] is True
    assert result["status"] != "MISSING"
    assert result["evidence_kind"] == "provider_evidence_v1"
    assert result["read_only"] is True
    assert result["network_calls"] == 0
    assert result["model_calls"] == 0
    assert result["backfilled"] is False
    assert result["missing_fields"] == []
    assert result["mismatches"] == []
    assert result["invalid"] == []
    assert result["request"]["request_id"] == document["request"]["request_id"]
    assert result["request"]["prompt_sha256"] == _sha(document["request"]["prompt_text"])
    assert result["request"]["prompt_content_present"] is True
    assert result["response"]["response_sha256"] == _sha(document["response"]["text"])
    assert result["response"]["response_content_present"] is True
    assert result["response"]["finish_reason"] == "stop"
    assert result["response"]["usage"] == {
        "prompt_tokens": 10,
        "completion_tokens": 5,
        "total_tokens": 15,
    }
    assert result["provider"]["provider"] == "deepseek"
    assert result["provider"]["model_requested"] == "deepseek-chat"
    assert result["provider"]["model_returned"] == "deepseek-flash"
    assert result["timeout"]["timeout_seconds"] == 120.0
    assert result["retry"]["attempts"] == 1
    assert result["retry"]["call_succeeded"] is True
    assert result["rate_limit"]["limited"] is False
    assert result["checks"]["response_sha256_matches_content"] is True
    assert result["checks"]["prompt_sha256_matches_content"] is True
    assert result["checks"]["no_secret_fields"] is True
    assert _tree_hashes(tmp_path) == before


def test_missing_request_id_is_missing_and_never_backfilled(tmp_path: Path) -> None:
    def remove_id(doc: dict[str, Any]) -> None:
        doc["request"].pop("request_id")
        doc["request"].pop("request_id_status")
        # Extra hashes must never be used as a request ID.
        doc["plan_sha256"] = "a" * 64
        doc["candidate_sha256"] = "b" * 64

    document, result = _mutated(tmp_path, remove_id)
    assert result["status"] == "MISSING"
    assert result["complete"] is False
    assert "request_id" in result["missing_fields"]
    assert result["request"]["request_id"] is None
    assert result["request"]["request_id"] is None
    assert result["backfilled"] is False
    assert result["checks"]["request_id_present"] is False
    # The response evidence remains valid; only request ID is missing.
    assert result["response"]["response_sha256"] == _sha(document["response"]["text"])
    assert "response_sha256" not in result["missing_fields"]

    def not_provided(doc: dict[str, Any]) -> None:
        doc["request"]["request_id_status"] = "not_provided_by_provider"

    _document, status = _mutated(tmp_path, not_provided)
    assert status["status"] == "MISSING"
    assert status["request"]["request_id"] is None
    assert "request_id" in status["missing_fields"]
    assert status["checks"]["request_id_status_available"] is False

    def not_captured(doc: dict[str, Any]) -> None:
        doc["request"]["request_id"] = None
        doc["request"]["request_id_status"] = "not_captured"

    _document, status = _mutated(tmp_path, not_captured)
    assert status["status"] == "MISSING"
    assert "request_id" in status["missing_fields"]


def test_missing_response_hash_is_missing_and_never_backfilled(tmp_path: Path) -> None:
    document = _canonical()
    document["response"].pop("response_sha256")
    path = _write(tmp_path, document)
    result = check.check_live_ai_evidence(path)
    assert result["status"] == "MISSING"
    assert result["complete"] is False
    assert "response_sha256" in result["missing_fields"]
    assert result["response"]["response_sha256"] is None
    assert result["backfilled"] is False
    # Content is present, but its observed hash is never substituted for the
    # missing declared response_sha256 and no computed field is emitted.
    assert result["response"]["response_content_present"] is True
    assert "computed_response_sha256" not in result["response"]
    assert "response_sha256_matches_content" not in result["checks"]
    assert result["request"]["request_id"] == document["request"]["request_id"]
    assert result["status"] != "OK"


def test_invalid_request_id_status_and_hashes(tmp_path: Path) -> None:
    def bad_status(doc: dict[str, Any]) -> None:
        doc["request"]["request_id_status"] = "maybe"

    _document, result = _mutated(tmp_path, bad_status)
    assert result["status"] == "INVALID"
    assert "request_id_status_unknown" in result["invalid"]

    def bad_response_hash(doc: dict[str, Any]) -> None:
        doc["response"]["response_sha256"] = "not-a-sha"

    _document, result = _mutated(tmp_path, bad_response_hash)
    assert result["status"] == "INVALID"
    assert "response_sha256_invalid" in result["invalid"]
    assert result["response"]["response_sha256"] is None

    def bad_prompt_hash(doc: dict[str, Any]) -> None:
        doc["request"]["prompt_sha256"] = "xyz"

    _document, result = _mutated(tmp_path, bad_prompt_hash)
    assert result["status"] == "INVALID"
    assert "prompt_sha256_invalid" in result["invalid"]


def test_missing_timeout_retry_and_rate_limit_fields_are_missing(tmp_path: Path) -> None:
    def no_retry(doc: dict[str, Any]) -> None:
        doc.pop("retry")

    _document, result = _mutated(tmp_path, no_retry)
    assert result["status"] == "MISSING"
    assert "retry" in result["missing_fields"]

    def no_retry_attempts(doc: dict[str, Any]) -> None:
        doc["retry"].pop("attempts")

    _document, result = _mutated(tmp_path, no_retry_attempts)
    assert result["status"] == "MISSING"
    assert "retry.attempts" in result["missing_fields"]

    def no_rate_limit(doc: dict[str, Any]) -> None:
        doc.pop("rate_limit")

    _document, result = _mutated(tmp_path, no_rate_limit)
    assert result["status"] == "MISSING"
    assert "rate_limit" in result["missing_fields"]

    def no_rate_limit_remaining(doc: dict[str, Any]) -> None:
        doc["rate_limit"].pop("remaining")

    _document, result = _mutated(tmp_path, no_rate_limit_remaining)
    assert result["status"] == "MISSING"
    assert "rate_limit.remaining" in result["missing_fields"]

    def no_timeout(doc: dict[str, Any]) -> None:
        doc["request"].pop("timeout_seconds")

    _document, result = _mutated(tmp_path, no_timeout)
    assert result["status"] == "MISSING"
    assert "timeout_seconds" in result["missing_fields"]

    def no_provider_metadata(doc: dict[str, Any]) -> None:
        doc.pop("endpoint")
        doc["response"].pop("finish_reason")
        doc["response"].pop("created")
        doc["response"].pop("usage")

    _document, result = _mutated(tmp_path, no_provider_metadata)
    assert result["status"] == "MISSING"
    for field in ("endpoint", "finish_reason", "created", "usage"):
        assert field in result["missing_fields"], field


def test_invalid_timeout_retry_rate_limit_values(tmp_path: Path) -> None:
    def timeout_zero(doc: dict[str, Any]) -> None:
        doc["request"]["timeout_seconds"] = 0

    _document, result = _mutated(tmp_path, timeout_zero)
    assert result["status"] == "INVALID"
    assert "timeout_seconds_invalid" in result["invalid"]

    def timeout_string(doc: dict[str, Any]) -> None:
        doc["request"]["timeout_seconds"] = "120"

    _document, result = _mutated(tmp_path, timeout_string)
    assert result["status"] == "INVALID"

    def retry_zero_attempts(doc: dict[str, Any]) -> None:
        doc["retry"]["attempts"] = 0

    _document, result = _mutated(tmp_path, retry_zero_attempts)
    assert result["status"] == "INVALID"
    assert "retry_attempts_invalid" in result["invalid"]

    def retry_wrong_count(doc: dict[str, Any]) -> None:
        doc["retry"]["attempts"] = 3
        doc["retry"]["retries"] = 1
        doc["retry"]["attempt_history"] = [
            {"attempt": 1, "outcome": "success", "elapsed_seconds": 1.0},
            {"attempt": 2, "outcome": "success", "elapsed_seconds": 1.0},
            {"attempt": 3, "outcome": "success", "elapsed_seconds": 1.0},
        ]

    _document, result = _mutated(tmp_path, retry_wrong_count)
    assert result["status"] == "INVALID"
    assert "retry_retries_does_not_match_attempts" in result["invalid"]

    def retry_exceeds_max(doc: dict[str, Any]) -> None:
        doc["retry"]["attempts"] = 4
        doc["retry"]["retries"] = 3
        doc["retry"]["max_attempts"] = 3

    _document, result = _mutated(tmp_path, retry_exceeds_max)
    assert result["status"] == "INVALID"
    assert "retry_attempts_exceed_max_attempts" in result["invalid"]

    def history_length(doc: dict[str, Any]) -> None:
        doc["retry"]["attempts"] = 2
        doc["retry"]["retries"] = 1
        doc["retry"]["attempt_history"] = [
            {"attempt": 1, "outcome": "success", "elapsed_seconds": 1.0}
        ]

    _document, result = _mutated(tmp_path, history_length)
    assert result["status"] == "INVALID"
    assert "retry_attempt_history_length_mismatch" in result["invalid"]

    def history_bad_outcome(doc: dict[str, Any]) -> None:
        doc["retry"]["attempt_history"][0]["outcome"] = "maybe"

    _document, result = _mutated(tmp_path, history_bad_outcome)
    assert result["status"] == "INVALID"
    assert "retry_attempt_history[0]_outcome_invalid" in result["invalid"]

    def rate_limit_remaining(doc: dict[str, Any]) -> None:
        doc["rate_limit"]["remaining"] = 101
        doc["rate_limit"]["limit"] = 100

    _document, result = _mutated(tmp_path, rate_limit_remaining)
    assert result["status"] == "INVALID"
    assert "rate_limit_remaining_exceeds_limit" in result["invalid"]

    def limited_without_recovery(doc: dict[str, Any]) -> None:
        doc["rate_limit"]["limited"] = True
        doc["rate_limit"]["reset_at"] = None
        doc["rate_limit"]["retry_after_seconds"] = None

    _document, result = _mutated(tmp_path, limited_without_recovery)
    assert result["status"] == "INVALID"
    assert "rate_limit_limited_without_reset_or_retry_after" in result["invalid"]

    def negative_retry_after(doc: dict[str, Any]) -> None:
        doc["retry"]["retry_after_seconds"] = -1

    _document, result = _mutated(tmp_path, negative_retry_after)
    assert result["status"] == "INVALID"
    assert "retry_retry_after_seconds_invalid" in result["invalid"]


def test_timeout_retry_rate_limit_history_accepts_retries(tmp_path: Path) -> None:
    document = _canonical()
    document["retry"] = {
        "attempts": 3,
        "max_attempts": 3,
        "retries": 2,
        "retryable": True,
        "retry_after_seconds": 0.5,
        "attempt_history": [
            {"attempt": 1, "outcome": "timeout", "elapsed_seconds": 30.0},
            {
                "attempt": 2,
                "outcome": "rate_limited",
                "elapsed_seconds": 0.1,
                "retry_after_seconds": 0.5,
            },
            {"attempt": 3, "outcome": "success", "elapsed_seconds": 1.2},
        ],
    }
    document["rate_limit"] = {
        "limited": True,
        "limit": 100,
        "remaining": 0,
        "reset_at": "2026-12-24T00:01:00Z",
        "retry_after_seconds": 0.5,
    }
    path = _write(tmp_path, document)
    result = check.check_live_ai_evidence(path)
    assert result["status"] == "OK"
    assert result["retry"]["attempts"] == 3
    assert result["retry"]["retries"] == 2
    assert result["retry"]["attempt_outcomes"] == ["timeout", "rate_limited", "success"]
    assert result["retry"]["call_succeeded"] is True
    assert result["rate_limit"]["limited"] is True
    assert result["checks"]["rate_limit_limited_has_recovery"] is True
    assert result["checks"]["retry_counts_consistent"] is True


def test_response_and_prompt_hash_mismatches(tmp_path: Path) -> None:
    def tamper_response(doc: dict[str, Any]) -> None:
        doc["response"]["text"] = doc["response"]["text"] + " "

    _document, result = _mutated(tmp_path, tamper_response)
    assert result["status"] == "MISMATCH"
    assert "response_sha256_mismatch" in result["mismatches"]

    def tamper_prompt(doc: dict[str, Any]) -> None:
        doc["request"]["prompt_text"] = doc["request"]["prompt_text"] + " "

    _document, result = _mutated(tmp_path, tamper_prompt)
    assert result["status"] == "MISMATCH"
    assert "prompt_sha256_mismatch" in result["mismatches"]

    def path_differs(doc: dict[str, Any], root: Path) -> None:
        (root / "response.txt").write_text("different response", encoding="utf-8")
        doc["response"]["path"] = "response.txt"

    document = _canonical()
    path_differs(document, tmp_path)
    path = _write(tmp_path, document)
    result = check.check_live_ai_evidence(path)
    assert result["status"] == "MISMATCH"
    assert "response_text_and_path_differ" in result["mismatches"]

    # A response path alone (no inline text) is valid when its bytes hash correctly.
    response_bytes = b"response from file"
    (tmp_path / "response-only.txt").write_bytes(response_bytes)
    document = _canonical()
    document["response"].pop("text")
    document["response"]["path"] = "response-only.txt"
    document["response"]["response_sha256"] = hashlib.sha256(response_bytes).hexdigest()
    path = _write(tmp_path, document, "evidence-file.json")
    result = check.check_live_ai_evidence(path)
    assert result["status"] == "OK"
    assert result["response"]["response_content_present"] is True


def test_missing_content_and_path_escape(tmp_path: Path) -> None:
    def no_response_content(doc: dict[str, Any]) -> None:
        doc["response"].pop("text")

    _document, result = _mutated(tmp_path, no_response_content)
    assert result["status"] == "MISSING"
    assert "response_content" in result["missing_fields"]
    assert result["response"]["response_content_present"] is False

    def no_prompt_content(doc: dict[str, Any]) -> None:
        doc["request"].pop("prompt_text")

    _document, result = _mutated(tmp_path, no_prompt_content)
    assert result["status"] == "MISSING"
    assert "prompt_content" in result["missing_fields"]

    def missing_response_file(doc: dict[str, Any]) -> None:
        doc["response"].pop("text")
        doc["response"]["path"] = "does-not-exist.txt"

    _document, result = _mutated(tmp_path, missing_response_file)
    assert result["status"] == "MISSING"
    assert "response_content" in result["missing_fields"]

    def escaped_path(doc: dict[str, Any]) -> None:
        doc["response"].pop("text")
        doc["response"]["path"] = "../outside.txt"

    _document, result = _mutated(tmp_path, escaped_path)
    assert result["status"] == "INVALID"
    assert "response_path_escapes_root" in result["invalid"]

    def wrong_content_hash(doc: dict[str, Any]) -> None:
        doc["response"]["response_sha256"] = "0" * 64

    _document, result = _mutated(tmp_path, wrong_content_hash)
    assert result["status"] == "MISMATCH"
    assert "response_sha256_mismatch" in result["mismatches"]


def test_legacy_existing_audit_records_are_missing_and_never_backfilled(
    tmp_path: Path,
) -> None:
    before = _tree_hashes(LEGACY_AUDIT_RECORDS.parent)
    result = check.check_live_ai_evidence(LEGACY_AUDIT_RECORDS)
    assert result["status"] == "MISSING"
    assert result["status"] != "OK"
    assert result["complete"] is False
    assert result["evidence_kind"] == "legacy_audit_records"
    assert result["request_id"] is None
    assert result["response_sha256"] is None
    assert result["backfilled"] is False
    assert len(result["runs"]) == 3
    for index, run in enumerate(result["runs"], start=1):
        assert run["run_index"] == index
        assert run["request_id"] is None
        assert run["response_sha256"] is None
        assert run["backfilled"] is False
        assert run["legacy_plan_sha256_matches_raw"] is True
        assert "request_id" in run["missing_fields"]
        assert "response_sha256" in run["missing_fields"]
        assert "timeout_seconds" in run["missing_fields"]
        assert "retry" in run["missing_fields"]
        assert "rate_limit" in run["missing_fields"]
        assert "response_metadata" in run["missing_fields"]
    for field in (
        "request_id",
        "response_sha256",
        "provider",
        "response_metadata",
        "timeout_seconds",
        "retry",
        "rate_limit",
    ):
        assert field in result["missing_fields"], field
    assert _tree_hashes(LEGACY_AUDIT_RECORDS.parent) == before

    # A legacy record whose plan_sha256 disagrees with raw is a MISMATCH.
    bad = tmp_path / "legacy-bad.json"
    bad.write_text(
        json.dumps(
            [
                {
                    "run_index": 1,
                    "plan_sha256": "0" * 64,
                    "prompt_sha256": "a" * 64,
                    "model": "deepseek-flash",
                    "usage": {"total_tokens": 1},
                    "raw": "response text",
                }
            ]
        ),
        encoding="utf-8",
    )
    bad_result = check.check_live_ai_evidence(bad)
    assert bad_result["status"] == "MISMATCH"
    assert "legacy_plan_sha256_mismatch_raw" in bad_result["mismatches"][0]


def test_secret_unknown_invalid_and_missing_evidence(tmp_path: Path) -> None:
    secret = "sk-synthetic-do-not-print-12345"
    document = _canonical()
    document["api_key"] = secret
    path = _write(tmp_path, document)
    result = check.check_live_ai_evidence(path)
    assert result["status"] == "INVALID"
    assert "secret_field_present" in result["invalid"]
    assert "api_key" in result["checks"]["secret_field_paths"]
    dumped = json.dumps(result)
    assert secret not in dumped

    unsupported = _write(tmp_path, {"schema_version": "ProviderEvidenceV9"})
    result = check.check_live_ai_evidence(unsupported)
    assert result["status"] == "UNSUPPORTED"
    assert any("unsupported_schema_version" in item for item in result["unknown"])

    invalid = tmp_path / "invalid.json"
    invalid.write_text("{not json", encoding="utf-8")
    result = check.check_live_ai_evidence(invalid)
    assert result["status"] == "INVALID"

    missing = check.check_live_ai_evidence(tmp_path / "missing.json")
    assert missing["status"] == "MISSING"
    assert missing["complete"] is False
    assert missing["missing_fields"] == ["evidence"]

    empty = _write(tmp_path, [], "empty.json")
    assert check.check_live_ai_evidence(empty)["status"] == "INVALID"


def test_cli_structured_json_and_exit_codes(tmp_path: Path) -> None:
    valid = _write(tmp_path, _canonical(), "valid.json")
    completed = subprocess.run(
        [sys.executable, str(SCRIPT), "--evidence", str(valid)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    document = json.loads(completed.stdout)
    assert document["schema"] == "LiveAIEvidenceCheckV1"
    assert document["status"] == "OK"
    assert document["network_calls"] == 0
    assert document["model_calls"] == 0

    missing_id = _canonical()
    missing_id["request"].pop("request_id")
    missing_id["request"].pop("request_id_status")
    path = _write(tmp_path, missing_id, "missing-id.json")
    completed = subprocess.run(
        [sys.executable, str(SCRIPT), "--evidence", str(path)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 1
    document = json.loads(completed.stdout)
    assert document["status"] == "MISSING"
    assert document["request"]["request_id"] is None
    assert "request_id" in document["missing_fields"]

    legacy = subprocess.run(
        [sys.executable, str(SCRIPT), "--evidence", str(LEGACY_AUDIT_RECORDS)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert legacy.returncode == 1
    legacy_doc = json.loads(legacy.stdout)
    assert legacy_doc["status"] == "MISSING"
    assert legacy_doc["request_id"] is None
    assert legacy_doc["response_sha256"] is None

    bad_root = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--evidence",
            str(valid),
            "--root",
            str(tmp_path / "no-such-root"),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_root.returncode == 2
    assert json.loads(bad_root.stdout)["error"] == "invalid_request"


def test_static_boundary_no_network_model_or_writes() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    for forbidden in (
        "urllib",
        "socket",
        "requests",
        "httpx",
        "http",
        "pipeline.ai",
        "pipeline.analyze",
        "pipeline.jobs",
        "pipeline.repair",
        "pipeline.verify",
        "subprocess",
    ):
        for name in imported:
            assert not (name == forbidden or name.startswith(forbidden + ".")), (name, forbidden)
    for forbidden_text in (
        ".write_text(",
        ".write_bytes(",
        "call_chat",
        "run_plan",
        "apply_strategy",
        "shell=True",
    ):
        assert forbidden_text not in source, forbidden_text
    # Audit only: only reads saved evidence content.
    assert ".read_bytes(" in source


def _write_fixture_matrix(root: Path) -> None:
    for fixture in check.SEVEN_FIXTURES:
        directory = root / fixture
        directory.mkdir(parents=True)
        (directory / "provider-evidence.json").write_text(
            json.dumps(_canonical()), encoding="utf-8"
        )
        (directory / "live-ai.json").write_text(
            json.dumps(
                {
                    "fixture_id": fixture,
                    "candidate_sha256": _sha(fixture),
                    "cloud_verification": {
                        "github_run_id": 50246974972,
                        "verifier_verdict": "verified",
                    },
                }
            ),
            encoding="utf-8",
        )


def test_seven_fixture_matrix_absent_root_is_not_run_missing(tmp_path: Path) -> None:
    result = check.audit_seven_fixture_evidence(tmp_path / "absent")
    assert result["schema"] == "LiveAIFixtureEvidenceMatrixV1"
    assert result["read_only"] is True
    assert result["network_calls"] == 0
    assert result["model_calls"] == 0
    assert result["status"] == "NOT_RUN"
    assert result["status"] != "OK"
    assert result["complete"] is False
    assert result["backfilled"] is False
    assert result["columns"] == list(check.MATRIX_COLUMNS)
    assert result["fixtures_root_exists"] is False
    assert len(result["rows"]) == 7
    assert [row["fixture"] for row in result["rows"]] == list(check.SEVEN_FIXTURES)
    assert result["missing_fixtures"] == list(check.SEVEN_FIXTURES)
    for row in result["rows"]:
        assert row["status"] == "NOT_RUN"
        assert row["evidence_dir_present"] is False
        assert row["missing_columns"] == list(check.MATRIX_COLUMNS[1:])
        for column in check.MATRIX_COLUMNS[1:]:
            assert row[column] == "MISSING", (row["fixture"], column)


def test_seven_fixture_matrix_complete_synthetic_and_missing_states(tmp_path: Path) -> None:
    root = tmp_path / "p0_live_ai_2026-12-18"
    _write_fixture_matrix(root)
    result = check.audit_seven_fixture_evidence(root)
    assert result["status"] == "OK"
    assert result["complete"] is True
    assert result["missing_fixtures"] == []
    assert len(result["rows"]) == 7
    for row in result["rows"]:
        assert row["status"] == "OK", row
        assert row["provider"] == "deepseek"
        assert row["model_requested"] == "deepseek-chat"
        assert row["model_returned"] == "deepseek-flash"
        assert row["request_id"] == "req_01HQ0000000000000000000000"
        assert row["prompt_sha256"] == _sha("system: audit only\nuser: return a plan")
        assert row["response_sha256"] == _sha('{"schema_version": 3, "plan_id": "synthetic-plan"}')
        assert row["usage"] == {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        assert row["retry"]["attempts"] == 1
        assert row["timeout"] == 120.0
        assert row["rate_limit"]["limited"] is False
        assert row["cloud_run"] == 50246974972
        assert row["candidate_sha256"] == _sha(row["fixture"])
        assert row["verifier_verdict"] == "verified"
        assert row["evidence_sha256"] == _sha(
            json.dumps(_canonical())  # same bytes written by _write_fixture_matrix
        )
        assert row["missing_columns"] == []

    # Remove provider evidence for one fixture: provider fields are MISSING while
    # documented live-ai fields remain; the matrix must not be OK.
    (root / "null-deref-01" / "provider-evidence.json").unlink()
    missing = check.audit_seven_fixture_evidence(root)
    assert missing["status"] == "MISSING"
    assert missing["complete"] is False
    row = next(item for item in missing["rows"] if item["fixture"] == "null-deref-01")
    assert row["status"] == "MISSING"
    for column in (
        "provider",
        "model_requested",
        "model_returned",
        "request_id",
        "prompt_sha256",
        "response_sha256",
        "usage",
        "retry",
        "timeout",
        "rate_limit",
    ):
        assert row[column] == "MISSING", column
    assert row["cloud_run"] == 50246974972
    assert row["candidate_sha256"] == _sha("null-deref-01")
    assert row["verifier_verdict"] == "verified"
    assert row["evidence_sha256"] == "MISSING"

    # Remove one fixture directory entirely: that row is NOT_RUN, not OK.
    import shutil

    shutil.rmtree(root / "over-read-01")
    absent = check.audit_seven_fixture_evidence(root)
    row = next(item for item in absent["rows"] if item["fixture"] == "over-read-01")
    assert row["status"] == "NOT_RUN"
    assert row["evidence_dir_present"] is False
    assert absent["status"] == "MISSING"
    assert absent["complete"] is False


def test_matrix_cli_exit_codes_and_shape(tmp_path: Path) -> None:
    root = tmp_path / "matrix"
    _write_fixture_matrix(root)
    completed = subprocess.run(
        [sys.executable, str(SCRIPT), "--fixtures-root", str(root)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    document = json.loads(completed.stdout)
    assert document["schema"] == "LiveAIFixtureEvidenceMatrixV1"
    assert document["status"] == "OK"
    assert len(document["rows"]) == 7

    absent = subprocess.run(
        [sys.executable, str(SCRIPT), "--fixtures-root", str(tmp_path / "absent")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert absent.returncode == 1
    absent_doc = json.loads(absent.stdout)
    assert absent_doc["status"] == "NOT_RUN"
    assert absent_doc["rows"][0]["request_id"] == "MISSING"

    evidence = _write(tmp_path, _canonical(), "evidence.json")
    both = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--evidence",
            str(evidence),
            "--fixtures-root",
            str(root),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert both.returncode == 2
    assert json.loads(both.stdout)["error"] == "invalid_request"


CURRENT_MAIN_SHA = "dd6bc071ea53e41655a2b101689dbd044362df0a"
LIVE_EVIDENCE_DOCS = (
    ROOT / "docs/evidence/live-ai/live-ai-fixture-evidence-2026-12-24.md",
    ROOT / "docs/evidence/live-ai/live-ai-fixture-evidence-2026-12-24-pa4.md",
)


def test_current_main_refresh_docs_and_closed_unmerged_boundaries() -> None:
    for path in LIVE_EVIDENCE_DOCS:
        text = path.read_text(encoding="utf-8")
        for token in (
            CURRENT_MAIN_SHA,
            "1cc2139",
            "dd6bc07",
            "3e85fa1",
            "#354 CLOSED",
            "#445-#453",
            "77 open PRs",
            "27 open non-PR issues",
            "P0 37 / P1 24 / P2 7",
            "Batch 2A 13 PRs / 0 formal reviews",
            "#360/#361/#364/#366",
            "closed unmerged",
            "not main capability",
            "7/7 Cloud candidate",
            "MISSING/not_captured",
            "never backfilled",
            "OutcomeV2",
            "guest observation",
            "verifier verdict",
            "No full-verification",
        ):
            assert token in text, (path.name, token)
    assert "Current-main refresh (2026-12-25)" in check.__doc__
    assert CURRENT_MAIN_SHA in check.__doc__
    assert "#360/#361/#364/#366" in check.__doc__
    assert "never backfilled" in check.__doc__
    assert "no full-verification claim" in check.__doc__
