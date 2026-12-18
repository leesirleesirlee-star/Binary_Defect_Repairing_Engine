"""Tests for safe provider response metadata capture (issue #357)."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from pipeline.ai import provider
from pipeline.ai.provider import (
    ProviderError,
    ProviderTimeoutError,
    call_chat,
    extract_response_metadata,
    run_plan,
)
from pipeline.analyze import build_disassembly_view

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"
CONTRACT = json.loads(
    (ROOT / "fixtures" / "stack-overflow-01" / "contract.json").read_text(encoding="utf-8")
)
POC = {"input": "A" * 64, "observed_output": {"signal": "SIGSEGV"}}
CONTRACT_SHA = hashlib.sha256(
    (ROOT / "fixtures" / "stack-overflow-01" / "contract.json").read_bytes()
).hexdigest()
SECRET = "sk-test-secret-provider-key-12345"
LEGACY_KEYS = {
    "prompt_sha256",
    "response_sha256",
    "model",
    "usage",
    "schema_valid",
    "plan",
    "raw",
    "error",
}
PROVIDER_KEYS = {"provider_request_id", "request_id_status", "response_metadata"}
METADATA_KEYS = {
    "provider_request_id",
    "request_id_status",
    "model",
    "usage",
    "finish_reason",
    "created",
    "timestamp",
}


class _FakeHTTPResponse:
    def __init__(self, body: bytes | str) -> None:
        self._body = body.encode("utf-8") if isinstance(body, str) else body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False


def _install_fake_urlopen(
    monkeypatch: pytest.MonkeyPatch, items: list[Any]
) -> list[Any]:
    """Install a fake urlopen that returns bodies or raises exceptions in order."""
    queue = list(items)
    requests: list[Any] = []

    def fake_urlopen(request: Any, timeout: float | None = None) -> Any:
        requests.append(request)
        item = queue.pop(0)
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, _FakeHTTPResponse):
            return item
        return _FakeHTTPResponse(item)

    monkeypatch.setattr(provider.urllib.request, "urlopen", fake_urlopen)
    return requests


def _envelope(
    content: str,
    *,
    request_id: str | None = "chatcmpl-test-1",
    model: str = "deepseek-chat",
    usage: dict[str, Any] | None = None,
    finish_reason: str = "stop",
    created: int = 1700000000,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    envelope: dict[str, Any] = {
        "object": "chat.completion",
        "model": model,
        "created": created,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": finish_reason,
            }
        ],
        "usage": usage if usage is not None else {"prompt_tokens": 10, "total_tokens": 20},
    }
    if request_id is not None:
        envelope["id"] = request_id
    if extra:
        envelope.update(extra)
    return envelope


def _model_plan() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "plan_id": "model-invented",
        "fixture_id": "wrong-fixture",
        "contract_sha256": "0" * 64,
        "model": {"provider": "unknown", "name": "unknown", "prompt_sha256": "0" * 64},
        "diagnosis": {
            "function": "handle",
            "address": "0x401194",
            "instruction": "call strcpy@plt",
            "cwe": "CWE-121",
            "confidence": 0.9,
            "evidence": ["call site"],
        },
        "root_cause": "unbounded copy",
        "strategy": "trampoline_guard",
        "edits": [
            {
                "kind": "redirect_call",
                "address": "0x401194",
                "original_bytes": "e8 c7 fe ff ff",
                "new_bytes": "e8 87 00 00 00",
            }
        ],
        "stub": {"language": "asm", "source": "length check", "estimated_size_bytes": 69},
        "valid_path": "unchanged",
        "invalid_path": "rejected",
        "stated_criteria_coverage": [{"criterion": "c", "how": "h"}],
        "assumptions": [],
        "uncertainties": [],
        "verification_proposal": ["PoC"],
    }


@pytest.fixture(scope="module")
def view() -> dict:
    return build_disassembly_view(FIXTURE)


def test_call_chat_returns_raw_provider_response_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    envelope = _envelope(json.dumps({"ok": True}), request_id="req-call-1")
    requests = _install_fake_urlopen(monkeypatch, [json.dumps(envelope)])
    response = call_chat(
        "system",
        "user",
        SECRET,
        "deepseek-chat",
        base_url="https://provider.invalid/chat/completions",
    )
    assert response == envelope
    assert len(requests) == 1
    assert requests[0].headers["Authorization"] == f"Bearer {SECRET}"


def test_extract_response_metadata_with_id_present() -> None:
    usage = {
        "prompt_tokens": 3,
        "completion_tokens": 4,
        "total_tokens": 7,
        "prompt_tokens_details": {"cached_tokens": 1},
    }
    envelope = _envelope(
        "content",
        request_id="  chatcmpl-abc  ",
        model="deepseek-flash",
        usage=usage,
        finish_reason="stop",
        created=1700000001,
    )
    metadata = extract_response_metadata(envelope)
    assert metadata == {
        "provider_request_id": "chatcmpl-abc",
        "request_id_status": "available",
        "model": "deepseek-flash",
        "usage": usage,
        "finish_reason": "stop",
        "created": 1700000001,
        "timestamp": 1700000001,
    }
    assert set(metadata) == METADATA_KEYS


def test_extract_response_metadata_request_id_fallback_and_priority() -> None:
    metadata = extract_response_metadata(
        {
            "request_id": "req-fallback",
            "choices": [],
            "model": "m",
            "timestamp": "2026-12-18T00:00:00Z",
        }
    )
    assert metadata["provider_request_id"] == "req-fallback"
    assert metadata["request_id_status"] == "available"
    assert metadata["timestamp"] == "2026-12-18T00:00:00Z"
    assert metadata["created"] is None
    assert metadata["finish_reason"] is None

    preferred = extract_response_metadata({"id": "req-id", "request_id": "req-other"})
    assert preferred["provider_request_id"] == "req-id"
    fallback = extract_response_metadata({"id": "   ", "request_id": "req-fallback-2"})
    assert fallback["provider_request_id"] == "req-fallback-2"


def test_extract_response_metadata_reports_missing_or_invalid_id() -> None:
    cases = [
        {},
        {"id": None},
        {"id": ""},
        {"id": "   "},
        {"request_id": ""},
        {"id": 123},
        {"id": ["req"]},
        {"choices": [{"message": {"content": "x"}}]},
    ]
    for response in cases:
        metadata = extract_response_metadata(response)
        assert metadata["provider_request_id"] is None
        assert metadata["request_id_status"] == "not_provided_by_provider"
        assert set(metadata) == METADATA_KEYS
    for malformed in (None, [], "text", 42):
        metadata = extract_response_metadata(malformed)
        assert metadata["provider_request_id"] is None
        assert metadata["request_id_status"] == "not_provided_by_provider"
        assert metadata["model"] is None
        assert metadata["usage"] is None
        assert metadata["finish_reason"] is None
        assert metadata["created"] is None
        assert metadata["timestamp"] is None


def test_extract_response_metadata_handles_malformed_choices() -> None:
    for choices in (None, [], {}, [None], [{"message": {}}], [{"finish_reason": ""}]):
        metadata = extract_response_metadata({"id": "req-1", "choices": choices})
        assert metadata["provider_request_id"] == "req-1"
        assert metadata["finish_reason"] is None
    metadata = extract_response_metadata({"choices": [{"finish_reason": "length"}]})
    assert metadata["finish_reason"] == "length"


def test_extract_response_metadata_excludes_headers_authorization_and_api_key() -> None:
    response = _envelope(
        "content",
        request_id="req-safe-1",
        usage={
            "total_tokens": 5,
            "authorization": f"Bearer {SECRET}",
            "headers": {"Authorization": f"Bearer {SECRET}"},
            "nested": {"api_key": SECRET, "ok": 1},
        },
        extra={
            "headers": {"Authorization": f"Bearer {SECRET}", "X-Api-Key": SECRET},
            "authorization": f"Bearer {SECRET}",
            "api_key": SECRET,
        },
    )
    metadata = extract_response_metadata(response)
    serialized = json.dumps(metadata)
    assert SECRET not in serialized
    assert "authorization" not in serialized.lower()
    assert "headers" not in serialized.lower()
    assert "api_key" not in serialized.lower()
    assert metadata["usage"] == {"total_tokens": 5, "nested": {"ok": 1}}


def test_extract_response_metadata_is_pure_and_does_not_alias_input() -> None:
    response = _envelope(
        "content",
        request_id="req-pure",
        usage={"total_tokens": 5, "nested": {"ok": 1}},
    )
    snapshot = copy.deepcopy(response)
    metadata = extract_response_metadata(response)
    assert response == snapshot
    assert metadata["usage"] is not response["usage"]
    metadata["usage"]["total_tokens"] = 99
    metadata["usage"]["nested"]["ok"] = 0
    assert response["usage"]["total_tokens"] == 5
    assert response["usage"]["nested"]["ok"] == 1


def test_run_plan_records_metadata_and_preserves_legacy_keys(
    view: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = json.dumps(_model_plan())
    usage = {"prompt_tokens": 7, "completion_tokens": 8, "total_tokens": 15}
    envelope = _envelope(
        content,
        request_id="chatcmpl-run-1",
        model="deepseek-chat",
        usage=usage,
        finish_reason="stop",
        created=1700000002,
    )
    requests = _install_fake_urlopen(monkeypatch, [json.dumps(envelope)])
    record = run_plan(
        CONTRACT,
        view,
        POC,
        api_key=SECRET,
        model="deepseek-chat",
        contract_sha256=CONTRACT_SHA,
        fixture_id="stack-overflow-01",
        base_url="https://provider.invalid/chat/completions",
    )
    assert record["schema_valid"] is True
    assert record["plan"] is not None
    assert record["raw"] == content
    assert record["response_sha256"] == hashlib.sha256(content.encode("utf-8")).hexdigest()
    assert record["model"] == "deepseek-chat"
    assert record["usage"] == usage
    assert record["error"] is None
    assert record["provider_request_id"] == "chatcmpl-run-1"
    assert record["request_id_status"] == "available"
    assert record["response_metadata"] == {
        "provider_request_id": "chatcmpl-run-1",
        "request_id_status": "available",
        "model": "deepseek-chat",
        "usage": usage,
        "finish_reason": "stop",
        "created": 1700000002,
        "timestamp": 1700000002,
    }
    assert set(record) == LEGACY_KEYS | PROVIDER_KEYS
    assert SECRET not in json.dumps(record)
    assert requests[0].headers["Authorization"] == f"Bearer {SECRET}"


def test_run_plan_hashes_raw_content_exactly(
    view: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = " \n" + json.dumps(_model_plan(), ensure_ascii=False, indent=1) + "\n "
    envelope = _envelope(content, request_id="req-exact")
    _install_fake_urlopen(monkeypatch, [json.dumps(envelope)])
    record = run_plan(
        CONTRACT,
        view,
        POC,
        api_key=SECRET,
        model="deepseek-chat",
        contract_sha256=CONTRACT_SHA,
        base_url="https://provider.invalid/chat/completions",
    )
    assert record["schema_valid"] is True
    assert record["raw"] == content
    assert record["response_sha256"] == hashlib.sha256(content.encode("utf-8")).hexdigest()
    assert record["provider_request_id"] == "req-exact"


def test_run_plan_with_missing_id_records_not_provided_by_provider(
    view: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = json.dumps(_model_plan())
    envelope = _envelope(content, request_id=None)
    envelope["request_id"] = ""
    _install_fake_urlopen(monkeypatch, [json.dumps(envelope)])
    record = run_plan(
        CONTRACT,
        view,
        POC,
        api_key=SECRET,
        model="deepseek-chat",
        contract_sha256=CONTRACT_SHA,
        base_url="https://provider.invalid/chat/completions",
    )
    assert record["schema_valid"] is True
    assert record["provider_request_id"] is None
    assert record["request_id_status"] == "not_provided_by_provider"
    assert record["response_metadata"]["provider_request_id"] is None
    assert record["response_metadata"]["request_id_status"] == "not_provided_by_provider"
    assert set(record) == LEGACY_KEYS | PROVIDER_KEYS


def test_run_plan_malformed_provider_responses_keep_metadata(
    view: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    cases = [
        ({}, None, "not_provided_by_provider"),
        ({"choices": []}, None, "not_provided_by_provider"),
        ({"choices": [{}]}, None, "not_provided_by_provider"),
        ({"choices": [{"message": {}}]}, None, "not_provided_by_provider"),
        (
            {
                "id": "req-malformed-1",
                "model": "deepseek-chat",
                "usage": {"total_tokens": 2},
                "choices": [{"message": {"content": 42}}],
            },
            "req-malformed-1",
            "available",
        ),
    ]
    for body, expected_id, expected_status in cases:
        _install_fake_urlopen(monkeypatch, [json.dumps(body)])
        record = run_plan(
            CONTRACT,
            view,
            POC,
            api_key=SECRET,
            model="deepseek-chat",
            contract_sha256=CONTRACT_SHA,
            base_url="https://provider.invalid/chat/completions",
        )
        assert record["schema_valid"] is False
        assert record["plan"] is None
        assert record["raw"] is None
        assert record["response_sha256"] is None
        assert record["error"] == "malformed provider response"
        assert record["provider_request_id"] == expected_id
        assert record["request_id_status"] == expected_status
        assert set(record) == LEGACY_KEYS | PROVIDER_KEYS
        assert set(record["response_metadata"]) == METADATA_KEYS
        if expected_id:
            assert record["model"] == "deepseek-chat"
            assert record["usage"] == {"total_tokens": 2}
            assert record["response_metadata"]["model"] == "deepseek-chat"
            assert record["response_metadata"]["usage"] == {"total_tokens": 2}


def test_run_plan_malformed_json_content_records_hash_and_metadata(
    view: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = "{not valid json"
    envelope = _envelope(content, request_id="req-bad-json", finish_reason="length")
    _install_fake_urlopen(monkeypatch, [json.dumps(envelope)])
    record = run_plan(
        CONTRACT,
        view,
        POC,
        api_key=SECRET,
        model="deepseek-chat",
        contract_sha256=CONTRACT_SHA,
        base_url="https://provider.invalid/chat/completions",
    )
    assert record["schema_valid"] is False
    assert record["plan"] is None
    assert record["raw"] == content
    assert record["response_sha256"] == hashlib.sha256(content.encode("utf-8")).hexdigest()
    assert record["error"] is None
    assert record["provider_request_id"] == "req-bad-json"
    assert record["request_id_status"] == "available"
    assert record["response_metadata"]["finish_reason"] == "length"
    assert set(record) == LEGACY_KEYS | PROVIDER_KEYS


def test_run_plan_undecodable_provider_envelope_is_a_malformed_record(
    view: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_fake_urlopen(monkeypatch, ["not-json-envelope"])
    record = run_plan(
        CONTRACT,
        view,
        POC,
        api_key=SECRET,
        model="deepseek-chat",
        contract_sha256=CONTRACT_SHA,
        base_url="https://provider.invalid/chat/completions",
    )
    assert record["schema_valid"] is False
    assert record["plan"] is None
    assert record["raw"] is None
    assert record["response_sha256"] is None
    assert record["error"] == "malformed provider response"
    assert record["provider_request_id"] is None
    assert record["request_id_status"] == "not_provided_by_provider"
    assert set(record) == LEGACY_KEYS | PROVIDER_KEYS


def test_run_plan_record_never_contains_headers_or_api_key(
    view: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = json.dumps(_model_plan())
    envelope = _envelope(
        content,
        request_id="req-safe-2",
        usage={
            "total_tokens": 3,
            "api_key": SECRET,
            "headers": {"Authorization": f"Bearer {SECRET}"},
        },
        extra={
            "headers": {"Authorization": f"Bearer {SECRET}"},
            "authorization": f"Bearer {SECRET}",
            "api_key": SECRET,
        },
    )
    _install_fake_urlopen(monkeypatch, [json.dumps(envelope)])
    record = run_plan(
        CONTRACT,
        view,
        POC,
        api_key=SECRET,
        model="deepseek-chat",
        contract_sha256=CONTRACT_SHA,
        base_url="https://provider.invalid/chat/completions",
    )
    serialized = json.dumps(record)
    assert SECRET not in serialized
    assert "authorization" not in serialized.lower()
    assert "api_key" not in serialized.lower()
    assert "headers" not in serialized.lower()
    assert record["usage"] == {"total_tokens": 3}
    assert record["response_metadata"]["usage"] == {"total_tokens": 3}


def test_http_failure_raises_provider_error_without_secret_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = json.dumps(
        {
            "error": f"bad credential {SECRET}",
            "echo": f"Authorization: Bearer {SECRET}",
        }
    ).encode("utf-8")
    error = urllib.error.HTTPError(
        "https://provider.invalid/chat/completions",
        401,
        "Unauthorized",
        {},
        io.BytesIO(body),
    )
    _install_fake_urlopen(monkeypatch, [error])
    with pytest.raises(ProviderError) as exc_info:
        call_chat(
            "system",
            "user",
            SECRET,
            "deepseek-chat",
            base_url="https://provider.invalid/chat/completions",
        )
    message = str(exc_info.value)
    assert message.startswith("provider HTTP 401:")
    assert SECRET not in message
    assert "[REDACTED]" in message


def test_run_plan_propagates_http_failure_without_secret_leak(
    view: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = json.dumps({"error": f"bad credential {SECRET}"}).encode("utf-8")
    error = urllib.error.HTTPError(
        "https://provider.invalid/chat/completions",
        500,
        "Server Error",
        {},
        io.BytesIO(body),
    )
    _install_fake_urlopen(monkeypatch, [error])
    with pytest.raises(ProviderError) as exc_info:
        run_plan(
            CONTRACT,
            view,
            POC,
            api_key=SECRET,
            model="deepseek-chat",
            contract_sha256=CONTRACT_SHA,
            base_url="https://provider.invalid/chat/completions",
        )
    message = str(exc_info.value)
    assert message.startswith("provider HTTP 500:")
    assert SECRET not in message


def test_url_failure_raises_provider_error_without_secret_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error = urllib.error.URLError(f"connection refused for {SECRET}")
    _install_fake_urlopen(monkeypatch, [error])
    with pytest.raises(ProviderError) as exc_info:
        call_chat(
            "system",
            "user",
            SECRET,
            "deepseek-chat",
            base_url="https://provider.invalid/chat/completions",
        )
    message = str(exc_info.value)
    assert message.startswith("provider unreachable:")
    assert SECRET not in message


def test_timeout_keeps_provider_timeout_error(monkeypatch: pytest.MonkeyPatch) -> None:
    error = urllib.error.URLError(TimeoutError("timed out"))
    _install_fake_urlopen(monkeypatch, [error])
    with pytest.raises(ProviderTimeoutError, match="provider timeout"):
        call_chat(
            "system",
            "user",
            SECRET,
            "deepseek-chat",
            base_url="https://provider.invalid/chat/completions",
        )


def test_metadata_is_per_call_and_cannot_mix_between_calls(
    view: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = json.dumps(_model_plan())
    first = _envelope(
        content,
        request_id="req-first",
        model="model-first",
        usage={"total_tokens": 1},
        created=100,
    )
    second = _envelope(
        content,
        request_id="req-second",
        model="model-second",
        usage={"total_tokens": 2},
        created=200,
    )
    _install_fake_urlopen(monkeypatch, [json.dumps(first), json.dumps(second)])
    kwargs: dict[str, Any] = {
        "api_key": SECRET,
        "model": "deepseek-chat",
        "contract_sha256": CONTRACT_SHA,
        "fixture_id": "stack-overflow-01",
        "base_url": "https://provider.invalid/chat/completions",
    }
    first_record = run_plan(CONTRACT, view, POC, **kwargs)
    second_record = run_plan(CONTRACT, view, POC, **kwargs)
    assert first_record["provider_request_id"] == "req-first"
    assert second_record["provider_request_id"] == "req-second"
    assert first_record["response_metadata"]["model"] == "model-first"
    assert second_record["response_metadata"]["model"] == "model-second"
    assert first_record["response_metadata"]["usage"] == {"total_tokens": 1}
    assert second_record["response_metadata"]["usage"] == {"total_tokens": 2}
    assert first_record["response_metadata"] is not second_record["response_metadata"]


def test_public_package_exports_metadata_helper() -> None:
    import pipeline.ai as ai

    assert ai.extract_response_metadata is extract_response_metadata
