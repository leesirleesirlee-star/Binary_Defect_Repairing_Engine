"""Read-only checker for saved live-AI Provider request/response evidence.

Module:infra (Sprint A / A15-A16). This script audits SAVED evidence only. It
never calls a network endpoint, never calls a model/provider, never runs
pipeline.ai and never writes or backfills evidence.

Input shapes
------------
1. Strict canonical ProviderEvidenceV1 JSON object:

   {
     "schema_version": "ProviderEvidenceV1",
     "provider": "deepseek",
     "model_requested": "deepseek-chat",
     "model_returned": "deepseek-flash",
     "endpoint": "https://api.deepseek.com/chat/completions",
     "started_at": "2026-12-24T00:00:00Z",
     "finished_at": "2026-12-24T00:00:02Z",
     "request": {
       "request_id": "req_...",          # required; missing => MISSING
       "request_id_status": "available", # optional; non-available => MISSING
       "prompt_sha256": "<64hex>",       # required
       "prompt_text": "...",             # or "prompt_path": "prompt.txt"
       "timeout_seconds": 120.0,
       "max_tokens": 4096,
       "temperature": 0.0
     },
     "response": {
       "response_sha256": "<64hex>",     # required; missing => MISSING
       "text": "...",                    # or "path": "response.txt"
       "finish_reason": "stop",
       "created": "2026-12-24T00:00:01Z",
       "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
     },
     "retry": {
       "attempts": 1, "max_attempts": 3, "retries": 0,
       "retryable": true, "retry_after_seconds": null,
       "attempt_history": [
         {"attempt": 1, "outcome": "success", "elapsed_seconds": 1.2}
       ]
     },
     "rate_limit": {
       "limited": false, "limit": 100, "remaining": 99,
       "reset_at": null, "retry_after_seconds": null
     }
   }

   A small set of flat aliases (provider_request_id/request_id,
   prompt_sha256, response_sha256, response_text/raw, timeout_seconds,
   response_metadata) is accepted for compatibility with #366-style records.

2. Legacy saved audit records: a JSON list (or single object) of the
   docs/plan/evidence/live-ai-2026-12-12/audit-records-3-runs.json shape
   (run_index, plan_sha256, prompt_sha256, model, usage, raw, error). Legacy
   plan_sha256 is checked against sha256(raw) for audit only; it is NEVER
   renamed to response_sha256 and never backfilled. Missing provider request
   ID / response hash / metadata / timeout / retry / rate-limit fields are
   reported as MISSING.

3. Seven-fixture matrix (--fixtures-root DIR): scans
   DIR/<fixture>/provider-evidence.json or provider-metadata.json plus optional
   live-ai.json and DIR/provenance-binding.json, and emits
   LiveAIFixtureEvidenceMatrixV1 rows for the seven P0 live-AI fixtures. If DIR
   or a fixture directory is absent, rows are NOT_RUN with every evidence field
   MISSING; nothing is backfilled. --evidence and --fixtures-root are mutually
   exclusive; with neither, the default fixtures root
   tests/cloud/p0_live_ai_2026-12-18 is scanned.

Current-main refresh (2026-12-25): current main is dd6bc071ea53e41655a2b101689dbd044362df0a;
#414 (1cc2139), #461 (dd6bc07) and #460 (3e85fa1; #354 CLOSED) are merged.
#360/#361/#364/#366 (and #370/#371) are closed unmerged and not main capability;
the historical 7/7 Cloud candidate evidence is controlled historical evidence
only, not main capability. Missing request_id/response_sha256/metadata remain
MISSING/not_captured and are never backfilled; no full-verification claim.

Statuses: OK, MISSING, MISMATCH, INVALID, UNKNOWN, UNSUPPORTED (plus NOT_RUN
for absent matrix fixture directories). Missing request ID or response hash is
always MISSING; nothing is inferred or backfilled.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from datetime import datetime
from pathlib import Path
from typing import Any

SCHEMA = "LiveAIEvidenceCheckV1"
SUPPORTED_SCHEMA = "ProviderEvidenceV1"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
TIMEOUT_MIN = 0.0

STATUS_OK = "OK"
STATUS_MISSING = "MISSING"
STATUS_MISMATCH = "MISMATCH"
STATUS_INVALID = "INVALID"
STATUS_UNKNOWN = "UNKNOWN"
STATUS_UNSUPPORTED = "UNSUPPORTED"
STATUS_NOT_RUN = "NOT_RUN"
MATRIX_SCHEMA = "LiveAIFixtureEvidenceMatrixV1"
SEVEN_FIXTURES = (
    "null-deref-01",
    "over-read-01",
    "format-string-01",
    "double-free-01",
    "use-after-free-01",
    "heap-overflow-01",
    "stack-overflow-01",
)
MATRIX_COLUMNS = (
    "fixture",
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
    "cloud_run",
    "candidate_sha256",
    "verifier_verdict",
    "evidence_sha256",
)
PROVIDER_EVIDENCE_FILES = ("provider-evidence.json", "provider-metadata.json")
ROOT = Path(__file__).resolve().parents[2]
STATUS_PRIORITY = {
    STATUS_INVALID: 5,
    STATUS_MISMATCH: 4,
    STATUS_UNSUPPORTED: 3,
    STATUS_UNKNOWN: 2,
    STATUS_MISSING: 1,
    STATUS_OK: 0,
}
SECRET_KEY_WORDS = (
    "api_key",
    "apikey",
    "authorization",
    "x-api-key",
    "deepseek_api_key",
    "access_token",
    "client_secret",
    "bearer",
)
RETRY_OUTCOMES = ("success", "timeout", "rate_limited", "error")


class EvidenceRequestError(ValueError):
    """Invalid CLI request (exit 2), not a finding about evidence."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64.fullmatch(value))


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _is_int(value: Any, minimum: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def _pick(*values: Any) -> Any:
    for value in values:
        if value is not None:
            return value
    return None


def _strict_json(data: bytes, label: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{label}: invalid JSON ({type(exc).__name__})") from exc


def _load_json(path: Path) -> tuple[Any, bytes | None, str | None, str | None]:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None, None, STATUS_MISSING, "evidence file missing"
    except OSError as exc:
        return None, None, STATUS_UNKNOWN, f"unreadable: {type(exc).__name__}"
    try:
        return _strict_json(raw, str(path)), raw, None, None
    except ValueError:
        return None, raw, STATUS_INVALID, "invalid JSON"


def _secret_paths(value: Any, prefix: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            normalized = str(key).strip().lower().replace("-", "_")
            if any(word in normalized for word in SECRET_KEY_WORDS):
                found.append(path)
            found.extend(_secret_paths(item, path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_secret_paths(item, f"{prefix}[{index}]"))
    return found


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


class _Check:
    def __init__(self) -> None:
        self.missing: list[str] = []
        self.mismatches: list[str] = []
        self.invalid: list[str] = []
        self.unknown: list[str] = []
        self.checks: dict[str, Any] = {}
        self.warnings: list[str] = []

    def require(self, name: str, present: bool) -> bool:
        if not present:
            if name not in self.missing:
                self.missing.append(name)
            return False
        return True

    def check(
        self,
        name: str,
        ok: bool,
        *,
        missing: str | None = None,
        mismatch: str | None = None,
    ) -> None:
        self.checks[name] = bool(ok)
        if not ok:
            if missing is not None:
                self.require(missing, False)
            if mismatch is not None and mismatch not in self.mismatches:
                self.mismatches.append(mismatch)

    def status(self) -> str:
        statuses: list[str] = []
        if self.invalid:
            statuses.append(STATUS_INVALID)
        if self.mismatches:
            statuses.append(STATUS_MISMATCH)
        if self.unknown:
            statuses.append(STATUS_UNKNOWN)
        if self.missing:
            statuses.append(STATUS_MISSING)
        if not statuses:
            return STATUS_OK
        return max(statuses, key=lambda item: STATUS_PRIORITY[item])


def _resolve_content(
    text_value: Any,
    path_value: Any,
    root: Path,
    label: str,
    check: _Check,
) -> bytes | None:
    """Read saved request/response content read-only; never write."""
    text_bytes: bytes | None = None
    path_bytes: bytes | None = None
    if text_value is not None:
        if not isinstance(text_value, str):
            check.invalid.append(f"{label}_text_invalid")
            return None
        text_bytes = text_value.encode("utf-8")
    if path_value is not None:
        if not isinstance(path_value, str) or not path_value:
            check.invalid.append(f"{label}_path_invalid")
            return None
        candidate = Path(path_value)
        if candidate.is_absolute():
            resolved = candidate.resolve()
        else:
            resolved = (root / candidate).resolve()
        try:
            resolved.relative_to(root.resolve())
        except ValueError:
            check.invalid.append(f"{label}_path_escapes_root")
            return None
        try:
            path_bytes = resolved.read_bytes()
        except FileNotFoundError:
            check.require(f"{label}_content", False)
            check.checks[f"{label}_path_exists"] = False
            return None
        except OSError:
            check.invalid.append(f"{label}_path_unreadable")
            return None
        check.checks[f"{label}_path_exists"] = True
    if text_bytes is None and path_bytes is None:
        check.require(f"{label}_content", False)
        return None
    if text_bytes is not None and path_bytes is not None and text_bytes != path_bytes:
        check.mismatches.append(f"{label}_text_and_path_differ")
    return text_bytes if text_bytes is not None else path_bytes


def _validate_usage(usage: Any, check: _Check) -> dict[str, Any] | None:
    if not isinstance(usage, dict):
        check.require("usage", False)
        return None
    check.checks["usage_present"] = True
    values: dict[str, int] = {}
    complete = True
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        value = usage.get(key)
        if not _is_int(value, 0):
            check.require(f"usage.{key}", False)
            complete = False
        else:
            values[key] = value
    if not complete:
        return None
    if values["prompt_tokens"] + values["completion_tokens"] != values["total_tokens"]:
        check.invalid.append("usage_total_tokens_mismatch")
    return values


def _validate_retry(retry: Any, check: _Check) -> dict[str, Any] | None:
    if retry is None:
        check.require("retry", False)
        return None
    if not isinstance(retry, dict):
        check.invalid.append("retry_not_object")
        return None
    check.checks["retry_present"] = True
    output: dict[str, Any] = {}
    required = ("attempts", "max_attempts", "retries", "retryable", "retry_after_seconds")
    for key in required:
        if key not in retry:
            check.require(f"retry.{key}", False)
    attempts = retry.get("attempts")
    max_attempts = retry.get("max_attempts")
    retries = retry.get("retries")
    retryable = retry.get("retryable")
    retry_after = retry.get("retry_after_seconds")
    if attempts is not None:
        if _is_int(attempts, 1):
            output["attempts"] = attempts
        else:
            check.invalid.append("retry_attempts_invalid")
    if max_attempts is not None:
        if _is_int(max_attempts, 1):
            output["max_attempts"] = max_attempts
        else:
            check.invalid.append("retry_max_attempts_invalid")
    if retries is not None:
        if _is_int(retries, 0):
            output["retries"] = retries
        else:
            check.invalid.append("retry_retries_invalid")
    if retryable is not None:
        if isinstance(retryable, bool):
            output["retryable"] = retryable
        else:
            check.invalid.append("retry_retryable_invalid")
    if retry_after is not None:
        if _is_number(retry_after) and float(retry_after) >= 0:
            output["retry_after_seconds"] = retry_after
        else:
            check.invalid.append("retry_retry_after_seconds_invalid")
    else:
        output["retry_after_seconds"] = None
    if (
        isinstance(attempts, int)
        and not isinstance(attempts, bool)
        and isinstance(max_attempts, int)
        and not isinstance(max_attempts, bool)
        and isinstance(retries, int)
        and not isinstance(retries, bool)
    ):
        if attempts > max_attempts:
            check.invalid.append("retry_attempts_exceed_max_attempts")
        if retries != attempts - 1:
            check.invalid.append("retry_retries_does_not_match_attempts")
        check.checks["retry_counts_consistent"] = (
            attempts <= max_attempts and retries == attempts - 1
        )
    history = retry.get("attempt_history")
    if history is not None:
        if not isinstance(history, list) or not history:
            check.invalid.append("retry_attempt_history_invalid")
        else:
            check.checks["retry_attempt_history_supplied"] = True
            if (
                isinstance(attempts, int)
                and not isinstance(attempts, bool)
                and len(history) != attempts
            ):
                check.invalid.append("retry_attempt_history_length_mismatch")
            outcomes: list[str] = []
            for index, entry in enumerate(history):
                if not isinstance(entry, dict):
                    check.invalid.append(f"retry_attempt_history[{index}]_not_object")
                    continue
                if entry.get("attempt") != index + 1:
                    check.invalid.append(f"retry_attempt_history[{index}]_index_mismatch")
                outcome = entry.get("outcome")
                if outcome not in RETRY_OUTCOMES:
                    check.invalid.append(f"retry_attempt_history[{index}]_outcome_invalid")
                else:
                    outcomes.append(outcome)
                elapsed = entry.get("elapsed_seconds")
                if elapsed is not None and not (_is_number(elapsed) and float(elapsed) >= 0):
                    check.invalid.append(f"retry_attempt_history[{index}]_elapsed_invalid")
                retry_after_value = entry.get("retry_after_seconds")
                if retry_after_value is not None and not (
                    _is_number(retry_after_value) and float(retry_after_value) >= 0
                ):
                    check.invalid.append(
                        f"retry_attempt_history[{index}]_retry_after_invalid"
                    )
            output["attempt_outcomes"] = outcomes
            output["call_succeeded"] = bool(outcomes) and outcomes[-1] == "success"
    elif isinstance(retries, int) and not isinstance(retries, bool) and retries > 0:
        check.warnings.append("retry_without_attempt_history")
    return output


def _validate_rate_limit(rate_limit: Any, check: _Check) -> dict[str, Any] | None:
    if rate_limit is None:
        check.require("rate_limit", False)
        return None
    if not isinstance(rate_limit, dict):
        check.invalid.append("rate_limit_not_object")
        return None
    check.checks["rate_limit_present"] = True
    required = ("limited", "limit", "remaining", "reset_at", "retry_after_seconds")
    for key in required:
        if key not in rate_limit:
            check.require(f"rate_limit.{key}", False)
    output: dict[str, Any] = {}
    limited = rate_limit.get("limited")
    if limited is not None:
        if isinstance(limited, bool):
            output["limited"] = limited
        else:
            check.invalid.append("rate_limit_limited_invalid")
    limit = rate_limit.get("limit")
    remaining = rate_limit.get("remaining")
    reset_at = rate_limit.get("reset_at")
    retry_after = rate_limit.get("retry_after_seconds")
    if limit is not None:
        if _is_int(limit, 0):
            output["limit"] = limit
        else:
            check.invalid.append("rate_limit_limit_invalid")
    else:
        output["limit"] = None
    if remaining is not None:
        if _is_int(remaining, 0):
            output["remaining"] = remaining
        else:
            check.invalid.append("rate_limit_remaining_invalid")
    else:
        output["remaining"] = None
    if (
        isinstance(limit, int)
        and not isinstance(limit, bool)
        and isinstance(remaining, int)
        and not isinstance(remaining, bool)
        and remaining > limit
    ):
        check.invalid.append("rate_limit_remaining_exceeds_limit")
    if reset_at is not None:
        if isinstance(reset_at, str) and reset_at:
            output["reset_at"] = reset_at
        else:
            check.invalid.append("rate_limit_reset_at_invalid")
    else:
        output["reset_at"] = None
    if retry_after is not None:
        if _is_number(retry_after) and float(retry_after) >= 0:
            output["retry_after_seconds"] = retry_after
        else:
            check.invalid.append("rate_limit_retry_after_seconds_invalid")
    else:
        output["retry_after_seconds"] = None
    if (
        limited is True
        and output.get("reset_at") is None
        and output.get("retry_after_seconds") is None
    ):
        check.invalid.append("rate_limit_limited_without_reset_or_retry_after")
        check.checks["rate_limit_limited_has_recovery"] = False
    elif limited is True:
        check.checks["rate_limit_limited_has_recovery"] = True
    return output


def _check_canonical(document: dict[str, Any], root: Path) -> dict[str, Any]:
    check = _Check()
    provider_meta = document.get("provider_metadata") if isinstance(
        document.get("provider_metadata"), dict
    ) else {}
    response_meta = document.get("response_metadata") if isinstance(
        document.get("response_metadata"), dict
    ) else {}
    request_block = document.get("request") if isinstance(document.get("request"), dict) else {}
    response_block = document.get("response") if isinstance(document.get("response"), dict) else {}
    timestamps = document.get("timestamps") if isinstance(document.get("timestamps"), dict) else {}
    if "request" in document and not isinstance(document.get("request"), dict):
        check.invalid.append("request_not_object")
    if "response" in document and not isinstance(document.get("response"), dict):
        check.invalid.append("response_not_object")
    if "response_metadata" in document and not isinstance(document.get("response_metadata"), dict):
        check.invalid.append("response_metadata_not_object")

    provider = _pick(document.get("provider"), provider_meta.get("provider"))
    model_requested = _pick(
        document.get("model_requested"),
        request_block.get("model"),
        provider_meta.get("model_requested"),
    )
    model_returned = _pick(
        document.get("model_returned"),
        response_block.get("model"),
        response_meta.get("model"),
        response_meta.get("model_returned"),
        document.get("model") if isinstance(document.get("model"), str) else None,
    )
    endpoint = _pick(
        document.get("endpoint"), document.get("provider_url"), provider_meta.get("endpoint")
    )
    request_id = _pick(
        request_block.get("request_id"),
        document.get("request_id"),
        document.get("provider_request_id"),
        response_meta.get("provider_request_id"),
    )
    request_id_status = _pick(
        request_block.get("request_id_status"),
        document.get("request_id_status"),
        response_meta.get("request_id_status"),
    )
    prompt_sha = _pick(request_block.get("prompt_sha256"), document.get("prompt_sha256"))
    prompt_text = _pick(
        request_block.get("prompt_text"),
        request_block.get("text"),
        request_block.get("content"),
        document.get("prompt_text"),
        document.get("request_text"),
    )
    prompt_path = _pick(
        request_block.get("prompt_path"),
        document.get("prompt_path"),
        document.get("request_path"),
    )
    response_sha = _pick(response_block.get("response_sha256"), document.get("response_sha256"))
    response_text = _pick(
        response_block.get("text"),
        response_block.get("content"),
        document.get("response_text"),
        document.get("raw"),
    )
    response_path = _pick(response_block.get("path"), document.get("response_path"))
    finish_reason = _pick(
        response_block.get("finish_reason"),
        document.get("finish_reason"),
        response_meta.get("finish_reason"),
    )
    created = _pick(
        response_block.get("created"),
        document.get("created"),
        response_meta.get("created"),
        response_meta.get("timestamp"),
    )
    usage = _pick(response_block.get("usage"), document.get("usage"), response_meta.get("usage"))
    started_at = _pick(document.get("started_at"), timestamps.get("started_at"))
    finished_at = _pick(document.get("finished_at"), timestamps.get("finished_at"))
    timeout_seconds = _pick(
        request_block.get("timeout_seconds"),
        document.get("timeout_seconds"),
        response_meta.get("timeout_seconds"),
    )
    retry = _pick(document.get("retry"), response_meta.get("retry"))
    rate_limit = _pick(document.get("rate_limit"), response_meta.get("rate_limit"))

    for name, value in (
        ("provider", provider),
        ("model_requested", model_requested),
        ("model_returned", model_returned),
        ("endpoint", endpoint),
    ):
        if check.require(name, isinstance(value, str) and bool(value.strip())):
            check.checks[f"{name}_present"] = True
        else:
            check.checks[f"{name}_present"] = False

    if request_id_status is not None:
        if request_id_status not in ("available", "not_provided_by_provider", "not_captured"):
            check.invalid.append("request_id_status_unknown")
        elif request_id_status != "available":
            check.missing.append("request_id")
            check.checks["request_id_status_available"] = False
        else:
            check.checks["request_id_status_available"] = True
    id_present = isinstance(request_id, str) and bool(request_id)
    check.check(
        "request_id_present",
        id_present,
        missing="request_id",
    )
    if check.checks.get("request_id_status_available") is False:
        id_present = False

    prompt_sha_ok = _is_hex64(prompt_sha)
    if prompt_sha is None:
        check.require("prompt_sha256", False)
        check.checks["prompt_sha256_valid"] = False
    elif not prompt_sha_ok:
        check.invalid.append("prompt_sha256_invalid")
        check.checks["prompt_sha256_valid"] = False
    else:
        check.checks["prompt_sha256_valid"] = True
    response_sha_ok = _is_hex64(response_sha)
    if response_sha is None:
        check.require("response_sha256", False)
        check.checks["response_sha256_valid"] = False
    elif not response_sha_ok:
        check.invalid.append("response_sha256_invalid")
        check.checks["response_sha256_valid"] = False
    else:
        check.checks["response_sha256_valid"] = True

    prompt_bytes = _resolve_content(prompt_text, prompt_path, root, "prompt", check)
    response_bytes = _resolve_content(response_text, response_path, root, "response", check)
    if prompt_bytes is not None and prompt_sha_ok:
        match = _sha256_bytes(prompt_bytes) == prompt_sha
        check.check("prompt_sha256_matches_content", match, mismatch="prompt_sha256_mismatch")
    if response_bytes is not None and response_sha_ok:
        match = _sha256_bytes(response_bytes) == response_sha
        check.check("response_sha256_matches_content", match, mismatch="response_sha256_mismatch")

    if check.require("finish_reason", isinstance(finish_reason, str) and bool(finish_reason)):
        check.checks["finish_reason_present"] = True
    if check.require("created", isinstance(created, str) and bool(created)):
        check.checks["created_present"] = True
    usage_values = _validate_usage(usage, check)
    check.checks["usage_valid"] = usage_values is not None

    started = _parse_timestamp(started_at)
    finished = _parse_timestamp(finished_at)
    if started_at is None:
        check.require("started_at", False)
    elif started is None:
        check.invalid.append("started_at_unparseable")
    if finished_at is None:
        check.require("finished_at", False)
    elif finished is None:
        check.invalid.append("finished_at_unparseable")
    if started is not None and finished is not None:
        if finished < started:
            check.invalid.append("finished_at_before_started_at")
        check.checks["timestamps_order_valid"] = finished >= started
    if started is not None and finished is not None:
        check.checks["elapsed_seconds"] = (finished - started).total_seconds()

    timeout_ok = False
    if timeout_seconds is None:
        check.require("timeout_seconds", False)
    elif _is_number(timeout_seconds) and float(timeout_seconds) > TIMEOUT_MIN:
        timeout_ok = True
        check.checks["timeout_seconds_valid"] = True
    else:
        check.invalid.append("timeout_seconds_invalid")
    retry_output = _validate_retry(retry, check)
    rate_limit_output = _validate_rate_limit(rate_limit, check)

    secrets = _secret_paths(document)
    if secrets:
        check.invalid.append("secret_field_present")
        check.checks["secret_field_paths"] = secrets
    else:
        check.checks["no_secret_fields"] = True

    status = check.status()
    return {
        "schema": SCHEMA,
        "read_only": True,
        "network_calls": 0,
        "model_calls": 0,
        "status": status,
        "complete": status == STATUS_OK,
        "evidence_kind": "provider_evidence_v1",
        "provider": {
            "provider": provider if isinstance(provider, str) else None,
            "model_requested": model_requested if isinstance(model_requested, str) else None,
            "model_returned": model_returned if isinstance(model_returned, str) else None,
            "endpoint": endpoint if isinstance(endpoint, str) else None,
        },
        "request": {
            "request_id": request_id if id_present else None,
            "request_id_status": request_id_status,
            "prompt_sha256": prompt_sha if prompt_sha_ok else None,
            "prompt_content_present": prompt_bytes is not None,
        },
        "response": {
            "response_sha256": response_sha if response_sha_ok else None,
            "response_content_present": response_bytes is not None,
            "finish_reason": finish_reason if isinstance(finish_reason, str) else None,
            "created": created if isinstance(created, str) else None,
            "usage": usage_values,
        },
        "timeout": {"timeout_seconds": timeout_seconds if timeout_ok else None},
        "retry": retry_output,
        "rate_limit": rate_limit_output,
        "missing_fields": sorted(set(check.missing)),
        "mismatches": list(check.mismatches),
        "invalid": list(check.invalid),
        "unknown": list(check.unknown),
        "warnings": list(check.warnings),
        "checks": check.checks,
        "backfilled": False,
        "note": (
            "Read-only saved-evidence audit. Missing request_id/response_sha256 is MISSING "
            "and is never backfilled; no network/model call was made."
        ),
    }


def _legacy_run(run: Any, index: int) -> dict[str, Any]:
    missing: list[str] = []
    mismatches: list[str] = []
    invalid: list[str] = []
    checks: dict[str, Any] = {}
    if not isinstance(run, dict):
        return {
            "run_index": index + 1,
            "status": STATUS_INVALID,
            "missing_fields": [],
            "mismatches": [],
            "invalid": ["legacy_run_not_object"],
            "checks": {},
            "request_id": None,
            "response_sha256": None,
        }
    plan_sha = run.get("plan_sha256")
    raw = run.get("raw")
    raw_sha = _sha256_bytes(raw.encode("utf-8")) if isinstance(raw, str) else None
    checks["legacy_plan_sha256_present"] = _is_hex64(plan_sha)
    checks["legacy_raw_present"] = isinstance(raw, str)
    if _is_hex64(plan_sha) and raw_sha is not None:
        checks["legacy_plan_sha256_matches_raw"] = plan_sha == raw_sha
        if plan_sha != raw_sha:
            mismatches.append("legacy_plan_sha256_mismatch_raw")
    else:
        checks["legacy_plan_sha256_matches_raw"] = None
        if not _is_hex64(plan_sha):
            missing.append("legacy_plan_sha256")
        if raw_sha is None:
            missing.append("legacy_raw")
    for name, present in (
        ("request_id", False),
        ("response_sha256", False),
        ("provider", False),
        ("endpoint", False),
        ("provider_metadata", False),
        ("response_metadata", False),
        ("finish_reason", False),
        ("created", False),
        ("started_at", False),
        ("finished_at", False),
        ("timeout_seconds", False),
        ("retry", False),
        ("rate_limit", False),
        ("prompt_content", False),
    ):
        checks[f"{name}_present"] = present
        if not present and name not in missing:
            missing.append(name)
    if isinstance(run.get("prompt_sha256"), str):
        checks["legacy_prompt_sha256_present"] = True
    else:
        missing.append("prompt_sha256")
    if isinstance(run.get("model"), str):
        checks["legacy_model_present"] = True
    else:
        missing.append("model_returned")
    if isinstance(run.get("usage"), dict):
        checks["legacy_usage_present"] = True
    else:
        missing.append("usage")
    statuses: list[str] = []
    if invalid:
        statuses.append(STATUS_INVALID)
    if mismatches:
        statuses.append(STATUS_MISMATCH)
    statuses.append(STATUS_MISSING if missing else STATUS_OK)
    status = (
        max(statuses, key=lambda item: STATUS_PRIORITY[item]) if statuses else STATUS_OK
    )
    return {
        "run_index": run.get("run_index", index + 1),
        "status": status,
        "plan_sha256": plan_sha if isinstance(plan_sha, str) else None,
        "legacy_raw_sha256": raw_sha,
        "legacy_plan_sha256_matches_raw": checks["legacy_plan_sha256_matches_raw"],
        "prompt_sha256": (
            run.get("prompt_sha256") if isinstance(run.get("prompt_sha256"), str) else None
        ),
        "model": run.get("model") if isinstance(run.get("model"), str) else None,
        "request_id": None,
        "response_sha256": None,
        "missing_fields": sorted(set(missing)),
        "mismatches": mismatches,
        "invalid": invalid,
        "checks": checks,
        "backfilled": False,
    }


def _check_legacy(document: Any, *, single: bool = False) -> dict[str, Any]:
    runs = [document] if single else document
    normalized: list[dict[str, Any]] = []
    missing_union: set[str] = set()
    mismatches: list[str] = []
    invalid: list[str] = []
    for index, run in enumerate(runs if isinstance(runs, list) else []):
        item = _legacy_run(run, index)
        normalized.append(item)
        missing_union.update(item["missing_fields"])
        mismatches.extend(f"run{item['run_index']}:{reason}" for reason in item["mismatches"])
        invalid.extend(f"run{item['run_index']}:{reason}" for reason in item["invalid"])
    if not normalized:
        invalid.append("legacy_audit_records_empty")
    statuses: list[str] = []
    if invalid:
        statuses.append(STATUS_INVALID)
    if mismatches:
        statuses.append(STATUS_MISMATCH)
    if missing_union:
        statuses.append(STATUS_MISSING)
    status = (
        max(statuses, key=lambda item: STATUS_PRIORITY[item]) if statuses else STATUS_OK
    )
    missing_fields = sorted(missing_union)
    return {
        "schema": SCHEMA,
        "read_only": True,
        "network_calls": 0,
        "model_calls": 0,
        "status": status,
        "complete": status == STATUS_OK,
        "evidence_kind": "legacy_audit_records",
        "request_id": None,
        "response_sha256": None,
        "missing_fields": missing_fields,
        "mismatches": mismatches,
        "invalid": invalid,
        "runs": normalized,
        "backfilled": False,
        "note": (
            "Legacy saved audit records do not carry provider request IDs, explicit "
            "response_sha256, response metadata, timeout/retry/rate-limit fields; "
            "reported MISSING and never backfilled. Legacy plan_sha256 is verified "
            "against raw content only for audit and is not renamed to response_sha256."
        ),
    }


def _load_optional_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def _matrix_status(statuses: list[str]) -> str:
    priority = {**STATUS_PRIORITY, STATUS_NOT_RUN: 0}
    non_ok = [status for status in statuses if status != STATUS_OK]
    if not non_ok:
        return STATUS_OK
    failing = [status for status in non_ok if status != STATUS_NOT_RUN]
    if failing:
        return max(failing, key=lambda item: priority.get(item, 0))
    return STATUS_NOT_RUN


def _matrix_config_value(
    live_ai: dict[str, Any] | None,
    fixture_provenance: dict[str, Any] | None,
    provenance: dict[str, Any] | None,
    *keys: str,
) -> Any:
    for mapping in (live_ai, fixture_provenance):
        if not isinstance(mapping, dict):
            continue
        current: Any = mapping
        for key in keys:
            if not isinstance(current, dict) or key not in current:
                current = None
                break
            current = current[key]
        if current not in (None, ""):
            return current
    if isinstance(provenance, dict):
        for key in keys:
            if key in provenance and provenance[key] not in (None, ""):
                if key in ("github_run_id", "verifier_verdict", "candidate_sha256"):
                    return provenance[key]
    return None


def audit_seven_fixture_evidence(
    fixtures_root: str | Path, fixtures: tuple[str, ...] = SEVEN_FIXTURES
) -> dict[str, Any]:
    """Build the read-only seven-fixture Provider evidence table.

    Missing fixture/evidence/fields are MISSING (or NOT_RUN when the fixture
    evidence directory is absent) and are never backfilled. No provider call
    or write is made.
    """
    root = Path(fixtures_root)
    provenance = _load_optional_json(root / "provenance-binding.json")
    if not isinstance(provenance, dict):
        provenance = None
    rows: list[dict[str, Any]] = []
    for fixture in fixtures:
        directory = root / fixture
        row: dict[str, Any] = {"fixture": fixture}
        missing_columns: list[str] = []
        if not directory.is_dir():
            for column in MATRIX_COLUMNS[1:]:
                row[column] = "MISSING"
                missing_columns.append(column)
            row["status"] = STATUS_NOT_RUN
            row["missing_columns"] = missing_columns
            row["evidence_dir_present"] = False
            row["note"] = "fixture evidence directory absent in checkout; NOT_RUN/MISSING"
            rows.append(row)
            continue
        live_ai = _load_optional_json(directory / "live-ai.json")
        if not isinstance(live_ai, dict):
            live_ai = None
        fixture_provenance = None
        if isinstance(provenance, dict) and isinstance(provenance.get("fixtures"), dict):
            candidate = provenance["fixtures"].get(fixture)
            if isinstance(candidate, dict):
                fixture_provenance = candidate
        evidence_path = None
        for name in PROVIDER_EVIDENCE_FILES:
            candidate_path = directory / name
            if candidate_path.is_file():
                evidence_path = candidate_path
                break
        checker_result: dict[str, Any] | None = None
        evidence_status = STATUS_MISSING
        evidence_sha = "MISSING"
        if evidence_path is not None:
            checker_result = check_live_ai_evidence(evidence_path, root=directory)
            evidence_status = checker_result.get("status", STATUS_UNKNOWN)
            evidence_sha = checker_result.get("evidence_sha256") or "MISSING"
        fields: dict[str, Any] = {}
        if checker_result is not None:
            provider_info = checker_result.get("provider") or {}
            request_info = checker_result.get("request") or {}
            response_info = checker_result.get("response") or {}
            retry_info = checker_result.get("retry")
            rate_limit_info = checker_result.get("rate_limit")
            timeout_info = checker_result.get("timeout") or {}
            fields = {
                "provider": provider_info.get("provider") or "MISSING",
                "model_requested": provider_info.get("model_requested") or "MISSING",
                "model_returned": provider_info.get("model_returned") or "MISSING",
                "request_id": request_info.get("request_id") or "MISSING",
                "prompt_sha256": request_info.get("prompt_sha256") or "MISSING",
                "response_sha256": response_info.get("response_sha256") or "MISSING",
                "usage": response_info.get("usage") or "MISSING",
                "retry": retry_info if isinstance(retry_info, dict) and retry_info else "MISSING",
                "timeout": timeout_info.get("timeout_seconds")
                if timeout_info.get("timeout_seconds") is not None
                else "MISSING",
                "rate_limit": rate_limit_info
                if isinstance(rate_limit_info, dict) and rate_limit_info
                else "MISSING",
            }
        else:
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
                fields[column] = "MISSING"
        cloud_run = _matrix_config_value(
            live_ai,
            fixture_provenance,
            provenance,
            "cloud_verification",
            "github_run_id",
        )
        if cloud_run is None:
            cloud_run = _matrix_config_value(
                live_ai, fixture_provenance, provenance, "github_run_id"
            )
        if cloud_run is None:
            cloud_run = _matrix_config_value(
                live_ai, fixture_provenance, provenance, "cloud_run_id"
            )
        if cloud_run is None and isinstance(provenance, dict):
            cloud_run = provenance.get("cloud_run_verified")
        candidate_sha = _matrix_config_value(
            live_ai, fixture_provenance, provenance, "candidate_sha256"
        )
        if candidate_sha is None:
            candidate_sha = _matrix_config_value(
                live_ai, fixture_provenance, provenance, "bindings", "candidate_sha256"
            )
        verdict = _matrix_config_value(
            live_ai, fixture_provenance, provenance, "cloud_verification", "verifier_verdict"
        )
        if verdict is None:
            verdict = _matrix_config_value(
                live_ai, fixture_provenance, provenance, "verifier_verdict"
            )
        row.update(fields)
        row["cloud_run"] = cloud_run if cloud_run is not None else "MISSING"
        row["candidate_sha256"] = candidate_sha if candidate_sha is not None else "MISSING"
        row["verifier_verdict"] = verdict if verdict is not None else "MISSING"
        row["evidence_sha256"] = evidence_sha
        for column in MATRIX_COLUMNS[1:]:
            if row.get(column) == "MISSING" and column not in missing_columns:
                missing_columns.append(column)
        row["missing_columns"] = missing_columns
        row["evidence_dir_present"] = True
        row["evidence_file"] = evidence_path.name if evidence_path is not None else None
        statuses = [STATUS_OK if evidence_status == STATUS_OK else evidence_status]
        if missing_columns:
            statuses.append(STATUS_MISSING)
        if evidence_status == STATUS_OK and not missing_columns:
            row["status"] = STATUS_OK
        else:
            row["status"] = _matrix_status(statuses)
        rows.append(row)
    overall = _matrix_status([row["status"] for row in rows])
    return {
        "schema": MATRIX_SCHEMA,
        "read_only": True,
        "network_calls": 0,
        "model_calls": 0,
        "fixtures_root": str(root),
        "fixtures_root_exists": root.is_dir(),
        "columns": list(MATRIX_COLUMNS),
        "rows": rows,
        "status": overall,
        "complete": overall == STATUS_OK,
        "missing_fixtures": [
            row["fixture"] for row in rows if row["status"] == STATUS_NOT_RUN
        ],
        "backfilled": False,
        "note": (
            "Read-only seven-fixture Provider evidence table. Missing evidence/fields are "
            "MISSING (or NOT_RUN when the fixture evidence directory is absent) and are "
            "never backfilled; no network/model call was made."
        ),
    }


def check_live_ai_evidence(
    evidence_path: str | Path, *, root: str | Path | None = None
) -> dict[str, Any]:
    """Audit one saved Provider evidence document read-only."""
    path = Path(evidence_path)
    document, raw, error_status, error_detail = _load_json(path)
    base: dict[str, Any] = {
        "schema": SCHEMA,
        "read_only": True,
        "network_calls": 0,
        "model_calls": 0,
        "evidence_path": str(path),
    }
    if raw is not None:
        base["evidence_sha256"] = _sha256_bytes(raw)
    if error_status is not None:
        base.update(
            {
                "status": error_status,
                "complete": False,
                "evidence_kind": "unknown",
                "missing_fields": ["evidence"] if error_status == STATUS_MISSING else [],
                "mismatches": [],
                "invalid": [] if error_status != STATUS_INVALID else ["evidence_invalid_json"],
                "error": error_detail,
                "backfilled": False,
            }
        )
        return base
    root_path = Path(root) if root is not None else path.parent
    if not root_path.is_dir():
        raise EvidenceRequestError("root must be an existing directory")
    if isinstance(document, list):
        result = _check_legacy(document)
    elif isinstance(document, dict):
        schema_version = document.get("schema_version")
        if schema_version == SUPPORTED_SCHEMA:
            result = _check_canonical(document, root_path)
        elif "run_index" in document and "plan_sha256" in document:
            result = _check_legacy(document, single=True)
        elif isinstance(schema_version, str) and schema_version:
            result = {
                "schema": SCHEMA,
                "read_only": True,
                "network_calls": 0,
                "model_calls": 0,
                "status": STATUS_UNSUPPORTED,
                "complete": False,
                "evidence_kind": "unsupported_schema",
                "missing_fields": [],
                "mismatches": [],
                "invalid": [],
                "unknown": [f"unsupported_schema_version:{schema_version}"],
                "backfilled": False,
            }
        else:
            result = _check_canonical(document, root_path)
    else:
        result = {
            "schema": SCHEMA,
            "read_only": True,
            "network_calls": 0,
            "model_calls": 0,
            "status": STATUS_INVALID,
            "complete": False,
            "evidence_kind": "invalid",
            "missing_fields": [],
            "mismatches": [],
            "invalid": ["evidence_not_object_or_list"],
            "backfilled": False,
        }
    result = {**base, **result}
    return result


def _print_json(value: dict[str, Any]) -> None:
    print(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, default=None)
    parser.add_argument("--root", type=Path, default=None)
    parser.add_argument("--fixtures-root", type=Path, default=None)
    args = parser.parse_args(argv)
    if args.evidence is not None and args.fixtures_root is not None:
        _print_json(
            {
                "schema": SCHEMA,
                "read_only": True,
                "network_calls": 0,
                "model_calls": 0,
                "status": "ERROR",
                "error": "invalid_request",
                "detail": "use either --evidence or --fixtures-root, not both",
            }
        )
        return 2
    try:
        if args.fixtures_root is not None:
            result = audit_seven_fixture_evidence(args.fixtures_root)
        elif args.evidence is not None:
            result = check_live_ai_evidence(args.evidence, root=args.root)
        else:
            result = audit_seven_fixture_evidence(ROOT / "tests/cloud/p0_live_ai_2026-12-18")
    except EvidenceRequestError as exc:
        _print_json(
            {
                "schema": SCHEMA,
                "read_only": True,
                "network_calls": 0,
                "model_calls": 0,
                "status": "ERROR",
                "error": "invalid_request",
                "detail": str(exc),
            }
        )
        return 2
    _print_json(result)
    return 0 if result["status"] == STATUS_OK else 1


if __name__ == "__main__":
    raise SystemExit(main())
