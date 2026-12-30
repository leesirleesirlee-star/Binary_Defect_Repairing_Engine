"""SE-04C gate-ledger -> canonical SkillLibraryV1/snapshot + repair-hint bridge (module:evolve).

Bridge between the deterministic evolve gate ledger (SE-03 / gate.py) and the
canonical Experience Memory / Skill Library authority from #487
(`pipeline.evolve.experience_memory`).  It never introduces a second
authority: canonical snapshots, libraries and the append-only store remain the
only persistence/retrieval authority; the gate ledger remains the sole gate
decision record.

What this bridge does
---------------------
1. Validates a gate ledger revision and its accepted/active skills; retired,
   revoked, rejected, inactive or unapproved skills are excluded or rejected
   fail-closed.  Each accepted skill must be proven by an accepted history
   entry whose `accepted_changes.hypotheses` names it; a deterministic
   `gate_decision_sha256` over the gate decision/revision/proposal is bound
   into the canonical SkillLibraryV1 skill.
2. Builds a canonical child `ExperienceMemorySnapshotV1` from a canonical
   source snapshot (train cases/episodes/evidence restricted to the accepted
   active skills' bound source episodes; parent snapshot = source snapshot
   unless an explicit parent is supplied) and a canonical
   `SkillLibraryV1` (accepted active skills, exact binary/contract/defect
   scope, source episodes, evidence, gate decision hashes, source snapshot,
   provenance/expiry).
3. Binds provenance to the ledger SHA-256 and revision; optional append-only
   canonical `ExperienceMemoryStore` append (snapshot then library) with
   explicit parent checks and deterministic idempotent replay; stale/mismatched
   ledger revision/hash, tampered evidence/hash, duplicate skills or
   unapproved skills fail closed.
4. Retrieval for repair hints consumes canonical retrieval with exact binary +
   same contract + same defect-class scope only; canonical stale/revoked/
   expired checks apply; returns bounded lesson/precondition/behavior hints,
   deterministic participation proofs, and canonical participation records
   (unused hints can never be success; verified requires applied + entered
   prompt + non-revoked proof).

No repair_path.py / scripts / benchmark / M4 / M1 / governance changes; no
S3-complete or V2 claim.  This module only adds bridge code/tests.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from pipeline.evolve import experience_memory as canonical

BRIDGE_VERSION = "evolve-ledger-memory-bridge@1"
BRIDGE_SOURCE_KIND = "evolve-gate-ledger-bridge-v1"
BRIDGE_REPORT_KIND = "LedgerMemoryBridgeV1"
REPAIR_RETRIEVAL_KIND = "RepairMemoryHintsV1"
HINT_BLOCK_KIND = "RepairMemoryHintBlockV1"
AUTHORITY_MODULE = "pipeline.evolve.experience_memory"
LEDGER_SCHEMA_VERSION = 1
_BUILDER_RE = re.compile(
    r"^evolve-ledger-memory-bridge@1:ledger-rev-([0-9]+):skill-prov-([0-9a-f]{64})$"
)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_UTC = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_HIDDEN_KEY_TOKENS = (
    "truth",
    "hidden",
    "expected",
    "golden",
    "answer",
    "sealed",
    "holdout",
    "training_data",
    "label",
)


class BridgeError(ValueError):
    """Fail-closed bridge error with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_json(value: Any) -> str:
    return _sha256_bytes(_canonical_json(value).encode("utf-8"))


def _require_slug(value: Any, field: str, code: str = "invalid_field") -> str:
    if not isinstance(value, str) or not _SLUG.fullmatch(value):
        raise BridgeError(code, f"{field} must be a valid slug")
    return value


def _require_hex64(value: Any, field: str, code: str = "invalid_field") -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise BridgeError(code, f"{field} must be 64 lowercase hex")
    return value


def _require_str(value: Any, field: str, code: str = "invalid_field") -> str:
    if not isinstance(value, str) or not value.strip():
        raise BridgeError(code, f"{field} must be a non-empty string")
    return value


def _require_int(value: Any, field: str, code: str = "invalid_field", *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise BridgeError(code, f"{field} must be an int >= {minimum}")
    return value


def _require_utc(value: Any, field: str, code: str = "invalid_timestamp") -> str:
    if not isinstance(value, str) or not _UTC.fullmatch(value):
        raise BridgeError(code, f"{field} must be UTC YYYY-MM-DDTHH:MM:SSZ")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise BridgeError(code, f"{field} invalid UTC time") from exc
    return value


def _now_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


_HIDDEN_FORBIDDEN_TOKENS = (
    "truth",
    "hidden",
    "oracle",
    "gold",
    "answer",
    "sealed",
    "holdout",
    "training_data",
    "expected",
    "label",
)
_HIDDEN_ALLOW_DERIVED = frozenset({"reason", "reasons"})
_HIDDEN_ALLOW_OPAQUE = frozenset(
    {
        "label",
        "labels",
        "reason",
        "reasons",
        "case_id",
        "case_ids",
        "defect_class",
        "message",
        "detail",
        "details",
        "explanation",
    }
)
_HIDDEN_CASE_MAP_FIELDS = frozenset({"participation", "attribution"})
_HIDDEN_FLAGS = frozenset({"hidden_truth_included", "sealed_visible"})
_ZERO_WIDTH_CHARS = dict.fromkeys(
    map(
        ord,
        "\u00ad\u180e\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d"
        "\u202e\u2060\u2061\u2062\u2063\u2064\ufeff",
    )
)
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a",
        "в": "b",
        "е": "e",
        "к": "k",
        "м": "m",
        "н": "h",
        "о": "o",
        "р": "p",
        "с": "c",
        "т": "t",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ӏ": "l",
        "ɡ": "g",
        "ʏ": "y",
        "α": "a",
        "β": "b",
        "ε": "e",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "μ": "m",
        "η": "n",
    }
)


def _decode_hidden_escapes(value: str) -> str:
    text = value
    bs = chr(92)
    for _ in range(2):
        if (bs + "u") not in text and (bs + "x") not in text and (bs + "/") not in text:
            break
        decoded = re.sub(
            re.escape(bs) + r"u([0-9a-fA-F]{4})",
            lambda m: chr(int(m.group(1), 16)),
            text,
        )
        decoded = re.sub(
            re.escape(bs) + r"x([0-9a-fA-F]{2})",
            lambda m: chr(int(m.group(1), 16)),
            decoded,
        )
        decoded = decoded.replace(bs + "/", "/")
        if decoded == text:
            break
        text = decoded
    return text


def _normalize_hidden_key(key: str) -> tuple[str, list[str]]:
    text = _decode_hidden_escapes(key)
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if ord(ch) not in _ZERO_WIDTH_CHARS)
    text = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cf", "Cc"))
    text = text.casefold().translate(_HOMOGLYPHS)
    normalized = re.sub(r"[^a-z0-9]+", "_", text).strip("_")
    tokens = [token for token in normalized.split("_") if token]
    return normalized, tokens


def _dangerous_hidden_key(key: str, mode: str) -> bool:
    if mode == "case_map":
        return False
    normalized, _tokens = _normalize_hidden_key(key)
    allow = _HIDDEN_ALLOW_DERIVED if mode == "derived" else _HIDDEN_ALLOW_OPAQUE
    if normalized in allow:
        return False
    return any(token in normalized for token in _HIDDEN_FORBIDDEN_TOKENS)


def _decode_double_encoded_json(value: str) -> Any:
    text = value.strip()
    for _ in range(2):
        if not text or text[0] not in '"{[':
            return None
        try:
            decoded = json.loads(text)
        except (ValueError, TypeError):
            return None
        if isinstance(decoded, (dict, list)):
            return decoded
        if isinstance(decoded, str) and decoded != text:
            text = decoded.strip()
            continue
        return None
    return None


def _scan_hidden_truth(value: Any, *, mode: str = "opaque", path: str = "") -> None:
    """Canonical HiddenTruthScanPolicyV1 shared tokenizer/allowlist/path rules."""
    if mode not in ("derived", "opaque", "case_map"):
        raise BridgeError("hidden_truth_forbidden", f"invalid scan mode {mode!r}")
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise BridgeError("hidden_truth_forbidden", f"{path} key is not a string")
            normalized, _tokens = _normalize_hidden_key(key)
            child_path = f"{path}.{key}" if path else key
            if normalized in _HIDDEN_FLAGS:
                if child is not False:
                    raise BridgeError("hidden_truth_forbidden", child_path)
                continue
            if mode == "case_map":
                _scan_hidden_truth(child, mode="opaque", path=child_path)
                continue
            if _dangerous_hidden_key(key, mode):
                raise BridgeError("hidden_truth_forbidden", child_path)
            if (
                mode == "opaque"
                and normalized in _HIDDEN_CASE_MAP_FIELDS
                and isinstance(child, dict)
            ):
                _scan_hidden_truth(child, mode="case_map", path=child_path)
                continue
            if isinstance(child, str):
                decoded = _decode_double_encoded_json(child)
                if decoded is not None:
                    _scan_hidden_truth(decoded, mode="opaque", path=child_path)
                    continue
            _scan_hidden_truth(child, mode=mode, path=child_path)
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _scan_hidden_truth(child, mode=mode, path=f"{path}[{index}]")


def _reject_hidden_truth(value: Any, path: str = "") -> None:
    _scan_hidden_truth(value, mode="derived", path=path)


def _check_hidden_key(key: Any, value: Any, path: str) -> None:
    if not isinstance(key, str):
        raise BridgeError("hidden_truth_forbidden", f"{path} key is not a string")
    normalized, _tokens = _normalize_hidden_key(key)
    if normalized == "hidden_truth_included":
        if value is not False:
            raise BridgeError("hidden_truth_forbidden", path)
        return
    if normalized == "sealed_visible":
        if value is not False:
            raise BridgeError("hidden_truth_forbidden", path)
        return
    if _dangerous_hidden_key(key, "derived"):
        raise BridgeError("hidden_truth_forbidden", path)


def _reject_dangerous_hidden(value: Any, path: str = "") -> None:
    _scan_hidden_truth(value, mode="opaque", path=path)


def _reject_ledger_hidden_truth(ledger: Mapping[str, Any]) -> None:
    for key in ledger:
        _check_hidden_key(key, ledger[key], str(key))
    for collection in ("active_skills", "retired_skills", "revoked_skills"):
        for index, entry in enumerate(ledger.get(collection) or []):
            _scan_hidden_truth(entry, mode="derived", path=f"{collection}[{index}]")
    for index, entry in enumerate(ledger.get("history") or []):
        if isinstance(entry, dict):
            for key in entry:
                _check_hidden_key(key, entry[key], f"history[{index}].{key}")
    _scan_hidden_truth(ledger, mode="opaque", path="ledger")


_CRITIC_REQUIRED_KEYS = frozenset(
    {
        "schema_version",
        "record_id",
        "proposal_id",
        "proposal_sha256",
        "judge_id",
        "judge_version",
        "prompt_sha256",
        "mode",
        "fit_evidence_sha256",
        "input_sha256",
        "output_sha256",
        "judge_called",
        "verdict",
        "visible_inputs",
        "sealed_visible",
        "authority",
    }
)
_CRITIC_OUTPUT_KEYS = frozenset({"output", "raw_verdict"})


def canonical_critic_record_id(critic: Mapping[str, Any]) -> str:
    # Canonical body excludes record_id and raw output keys (same candidates as #490).
    body = {
        key: value
        for key, value in critic.items()
        if key not in ({"record_id"} | _CRITIC_OUTPUT_KEYS)
    }
    return _sha256_json(body)


def _validate_production_critic_record(critic: Mapping[str, Any], index: int) -> None:
    name = f"history[{index}].critic_record"
    missing = sorted(_CRITIC_REQUIRED_KEYS - set(critic))
    if missing:
        raise BridgeError("ledger_inconsistent", f"{name} missing critic fields {missing}")
    if critic.get("schema_version") != 1:
        raise BridgeError("ledger_inconsistent", f"{name}.schema_version must be 1")
    if critic.get("authority") != "critic_advisory_not_verifier":
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.authority must be critic_advisory_not_verifier "
            "(gate-only provenance is not injectable critic approval)",
        )
    if critic.get("mode") != "production":
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.mode must be production (gate_only is not injectable critic approval)",
        )
    if critic.get("judge_called") is not True:
        raise BridgeError("ledger_inconsistent", f"{name}.judge_called must be true")
    if critic.get("sealed_visible") is not False:
        raise BridgeError("ledger_inconsistent", f"{name}.sealed_visible must be false")
    if "hidden_truth_included" in critic and critic.get("hidden_truth_included") is not False:
        raise BridgeError("ledger_inconsistent", f"{name}.hidden_truth_included must be false")
    for field in ("judge_id", "judge_version", "proposal_id"):
        value = critic.get(field)
        if not isinstance(value, str) or not value:
            raise BridgeError("ledger_inconsistent", f"{name}.{field} must be non-empty string")
    for field in (
        "proposal_sha256",
        "record_id",
        "prompt_sha256",
        "fit_evidence_sha256",
        "input_sha256",
        "output_sha256",
    ):
        _require_hex64(critic.get(field), f"{name}.{field}", "ledger_inconsistent")
    visible = critic.get("visible_inputs")
    if not isinstance(visible, list) or not all(isinstance(item, str) and item for item in visible):
        raise BridgeError("ledger_inconsistent", f"{name}.visible_inputs must be a list of strings")
    verdict = critic.get("verdict")
    if not isinstance(verdict, dict):
        raise BridgeError("ledger_inconsistent", f"{name}.verdict must be an object")
    if verdict.get("ok") is not True:
        raise BridgeError(
            "ledger_inconsistent", f"{name}.verdict.ok must be true for approved critic"
        )
    if verdict.get("stage") != "judge":
        raise BridgeError("ledger_inconsistent", f"{name}.verdict.stage must be judge")
    reason = verdict.get("reason")
    if not isinstance(reason, str) or not reason:
        raise BridgeError("ledger_inconsistent", f"{name}.verdict.reason must be non-empty string")
    output = critic.get("output")
    if not isinstance(output, dict):
        raise BridgeError("ledger_inconsistent", f"{name}.output raw critic output is required")
    if _sha256_json(output) != critic["output_sha256"]:
        raise BridgeError("ledger_inconsistent", f"{name}.output_sha256 does not bind raw output")
    candidates = [
        {
            key: value
            for key, value in critic.items()
            if key not in ({"record_id"} | _CRITIC_OUTPUT_KEYS)
        },
        {key: critic[key] for key in _CRITIC_REQUIRED_KEYS if key != "record_id"},
    ]
    if not any(_sha256_json(body) == critic["record_id"] for body in candidates):
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.record_id does not match canonical critic record body",
        )
    for source_field in (
        "source_proposal_id",
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
    ):
        if source_field in critic:
            if source_field.endswith("_sha256") or (
                source_field.endswith("_id") and "critic_record" in source_field
            ):
                _require_hex64(
                    critic[source_field], f"{name}.{source_field}", "ledger_inconsistent"
                )
            elif not isinstance(critic[source_field], str) or not critic[source_field]:
                raise BridgeError(
                    "ledger_inconsistent", f"{name}.{source_field} must be non-empty string"
                )


_SOURCE_FLAT_KEYS = frozenset(
    {
        "source_proposal_id",
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_judge_id",
        "source_judge_version",
        "source_prompt_sha256",
    }
)
_SOURCE_HEX_KEYS = frozenset(
    {
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_prompt_sha256",
        "critic_record_body_sha256",
        "critic_record_envelope_sha256",
        "gate_proposal_sha256",
        "gate_history_entry_sha256",
    }
)
_SOURCE_STR_KEYS = frozenset({"source_proposal_id", "source_judge_id", "source_judge_version"})
_SOURCE_OBJECT_FIELDS = frozenset({"source_critic_record", "critic_source_binding"})
_SOURCE_BINDING_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "source_proposal_id",
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_judge_id",
        "source_judge_version",
        "source_prompt_sha256",
        "critic_record_body_sha256",
        "critic_record_envelope_sha256",
        "gate_proposal_sha256",
        "gate_history_entry_sha256",
    }
)
_EVIDENCE_SOURCE_KEYS = frozenset(
    {
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_judge_id",
        "source_judge_version",
        "source_prompt_sha256",
    }
)
_EVIDENCE_HASH_DOMAIN_KEYS = frozenset(
    {
        "critic_record_body_sha256",
        "critic_record_envelope_sha256",
        "gate_proposal_sha256",
        "gate_history_entry_sha256",
    }
)


def _f2_hex(value: Any, path: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise BridgeError("ledger_inconsistent", f"{path} must be 64 lowercase hex")
    return value


def _f2_str(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise BridgeError("ledger_inconsistent", f"{path} must be non-empty string")
    return value


def _validate_source_critic_record(source: Any, index: int) -> dict[str, Any]:
    name = f"history[{index}].critic_record.source_critic_record"
    if not isinstance(source, dict):
        raise BridgeError("ledger_inconsistent", f"{name} must be an object")
    missing = sorted(_CRITIC_REQUIRED_KEYS - set(source))
    if missing:
        raise BridgeError("ledger_inconsistent", f"{name} missing critic fields {missing}")
    unknown_source = sorted(key for key in source if key.startswith("source_"))
    if unknown_source:
        raise BridgeError("ledger_inconsistent", f"{name} unknown source_* fields {unknown_source}")
    if source.get("schema_version") != 1:
        raise BridgeError("ledger_inconsistent", f"{name}.schema_version must be 1")
    for field, expected in (
        ("authority", "critic_advisory_not_verifier"),
        ("mode", "production"),
    ):
        if source.get(field) != expected:
            raise BridgeError("ledger_inconsistent", f"{name}.{field} must be {expected}")
    if source.get("judge_called") is not True:
        raise BridgeError("ledger_inconsistent", f"{name}.judge_called must be true")
    if source.get("sealed_visible") is not False:
        raise BridgeError("ledger_inconsistent", f"{name}.sealed_visible must be false")
    if "hidden_truth_included" in source and source["hidden_truth_included"] is not False:
        raise BridgeError("ledger_inconsistent", f"{name}.hidden_truth_included must be false")
    for field in ("judge_id", "judge_version", "proposal_id"):
        _f2_str(source.get(field), f"{name}.{field}")
    for field in (
        "proposal_sha256",
        "record_id",
        "prompt_sha256",
        "fit_evidence_sha256",
        "input_sha256",
        "output_sha256",
    ):
        _f2_hex(source.get(field), f"{name}.{field}")
    visible = source.get("visible_inputs")
    if not isinstance(visible, list) or not all(isinstance(x, str) and x for x in visible):
        raise BridgeError("ledger_inconsistent", f"{name}.visible_inputs invalid")
    verdict = source.get("verdict")
    if not isinstance(verdict, dict) or verdict.get("ok") is not True:
        raise BridgeError("ledger_inconsistent", f"{name}.verdict must be approved")
    if verdict.get("stage") != "judge":
        raise BridgeError("ledger_inconsistent", f"{name}.verdict.stage must be judge")
    _f2_str(verdict.get("reason"), f"{name}.verdict.reason")
    if "output" in source and "raw_verdict" in source:
        if _sha256_json(source["output"]) != _sha256_json(source["raw_verdict"]):
            raise BridgeError("ledger_inconsistent", f"{name} conflicting output/raw_verdict")
    raw = source["output"] if "output" in source else source.get("raw_verdict")
    raw_key = None
    if raw is not None:
        if not isinstance(raw, dict):
            raise BridgeError("ledger_inconsistent", f"{name} raw output/raw_verdict invalid")
        if _sha256_json(raw) != source["output_sha256"]:
            raise BridgeError(
                "ledger_inconsistent", f"{name}.output_sha256 does not bind raw output"
            )
        raw_key = "output" if "output" in source else "raw_verdict"
        output_sha = _sha256_json(raw)
    else:
        output_sha = source["output_sha256"]
    body = {key: source[key] for key in _CRITIC_REQUIRED_KEYS if key != "record_id"}
    body_hash = _sha256_json(body)
    if body_hash != source["record_id"]:
        raise BridgeError("ledger_inconsistent", f"{name}.record_id does not bind source body")
    return {
        "body_hash": body_hash,
        "full_hash": _sha256_json(source),
        "output_sha256": output_sha,
        "raw_key": raw_key,
    }


def _validate_critic_source_binding(
    critic: Mapping[str, Any],
    entry: Mapping[str, Any],
    decision: Mapping[str, Any],
    index: int,
    *,
    critic_proposal_sha: str,
    gate_bound: bool,
) -> None:
    name = f"history[{index}].critic_record"
    if not gate_bound:
        direct_keys = sorted(
            key for key in critic if key.startswith("source_") or key == "critic_source_binding"
        )
        if direct_keys:
            raise BridgeError(
                "ledger_inconsistent",
                f"{name} direct 484 merged-loop shape must not carry source binding fields "
                f"{direct_keys}",
            )
        if "critic_source_binding" in decision:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}].decision direct shape must not carry critic_source_binding",
            )
        evidence = decision.get("evidence")
        if isinstance(evidence, dict) and any(
            key.startswith("source_") or key in ("source_binding", "hash_domains")
            for key in evidence
        ):
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}].decision.evidence direct shape must not carry "
                "source binding fields",
            )
        return
    missing = sorted((_SOURCE_FLAT_KEYS | _SOURCE_OBJECT_FIELDS) - set(critic))
    if missing:
        raise BridgeError(
            "ledger_inconsistent",
            f"{name} gate-bound envelope missing source binding fields {missing}",
        )
    unknown_critic_source = sorted(
        key
        for key in critic
        if key.startswith("source_") and key not in (_SOURCE_FLAT_KEYS | {"source_critic_record"})
    )
    if unknown_critic_source:
        raise BridgeError(
            "ledger_inconsistent",
            f"{name} unknown source_* provenance fields {unknown_critic_source}",
        )
    for key in _SOURCE_FLAT_KEYS:
        value = critic[key]
        if key in _SOURCE_HEX_KEYS:
            _f2_hex(value, f"{name}.{key}")
        else:
            _f2_str(value, f"{name}.{key}")
    source = critic["source_critic_record"]
    source_info = _validate_source_critic_record(source, index)
    binding = critic["critic_source_binding"]
    if not isinstance(binding, dict) or set(binding) != _SOURCE_BINDING_KEYS:
        missing_b = sorted(_SOURCE_BINDING_KEYS - set(binding)) if isinstance(binding, dict) else []
        extra_b = sorted(set(binding) - _SOURCE_BINDING_KEYS) if isinstance(binding, dict) else []
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.critic_source_binding keys invalid (missing={missing_b}, extra={extra_b})",
        )
    if binding.get("kind") != "CriticSourceBindingV1":
        raise BridgeError("ledger_inconsistent", f"{name}.critic_source_binding.kind invalid")
    if binding.get("schema_version") != 1:
        raise BridgeError(
            "ledger_inconsistent", f"{name}.critic_source_binding.schema_version must be 1"
        )
    for key, value in binding.items():
        if key in ("kind", "schema_version"):
            continue
        if key in _SOURCE_HEX_KEYS:
            _f2_hex(value, f"{name}.critic_source_binding.{key}")
        else:
            _f2_str(value, f"{name}.critic_source_binding.{key}")
    for key in _SOURCE_FLAT_KEYS:
        if critic[key] != binding[key]:
            raise BridgeError(
                "ledger_inconsistent",
                f"{name}.{key} does not bind binding.{key}",
            )
    for flat_key, source_key in (
        ("source_proposal_id", "proposal_id"),
        ("source_proposal_sha256", "proposal_sha256"),
        ("source_critic_record_id", "record_id"),
    ):
        if critic[flat_key] != source[source_key]:
            raise BridgeError(
                "ledger_inconsistent",
                f"{name}.{flat_key} does not bind source_critic_record.{source_key}",
            )
    if binding["source_critic_record_id"] != source_info["body_hash"]:
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.source_critic_record_id does not bind source body hash",
        )
    if binding["critic_record_body_sha256"] != source_info["body_hash"]:
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.critic_source_binding.critic_record_body_sha256 mismatch",
        )
    if critic["source_critic_record_sha256"] != source_info["full_hash"]:
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.source_critic_record_sha256 does not bind source record",
        )
    if binding["critic_record_envelope_sha256"] != source_info["full_hash"]:
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.critic_source_binding.critic_record_envelope_sha256 mismatch",
        )
    relations = (
        ("source_fit_evidence_sha256", "fit_evidence_sha256", "fit_evidence_sha256"),
        ("source_judge_id", "judge_id", "judge_id"),
        ("source_judge_version", "judge_version", "judge_version"),
        ("source_prompt_sha256", "prompt_sha256", "prompt_sha256"),
    )
    for flat_key, source_key, envelope_key in relations:
        if critic[flat_key] != source[source_key] or critic[flat_key] != critic[envelope_key]:
            raise BridgeError(
                "ledger_inconsistent",
                f"{name}.{flat_key} does not bind source/envelope field",
            )
    if critic["source_output_sha256"] != source_info["output_sha256"] or (
        critic["source_output_sha256"] != critic["output_sha256"]
    ):
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.source_output_sha256 does not bind source/envelope output",
        )
    if source_info["raw_key"] is None:
        if (
            critic["output_sha256"] != source["output_sha256"]
            or _sha256_json(critic["output"]) != source["output_sha256"]
        ):
            raise BridgeError(
                "ledger_inconsistent",
                f"{name}.critic_record.output does not bind source output_sha256",
            )
    else:
        if _sha256_json(source[source_info["raw_key"]]) != _sha256_json(critic["output"]):
            raise BridgeError(
                "ledger_inconsistent",
                f"{name}.critic_record.output does not bind source critic output",
            )
    gate_sha = _sha256_json(entry["payload"])
    if gate_sha != entry["proposal_sha256"] or gate_sha != critic_proposal_sha:
        raise BridgeError("ledger_inconsistent", f"{name} gate proposal hash domain mismatch")
    if binding["gate_proposal_sha256"] != gate_sha:
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.critic_source_binding.gate_proposal_sha256 mismatch",
        )
    history_core = {
        key: value for key, value in entry.items() if key not in ("decision", "critic_record")
    }
    history_sha = _sha256_json(history_core)
    if binding["gate_history_entry_sha256"] != history_sha:
        raise BridgeError(
            "ledger_inconsistent",
            f"{name}.critic_source_binding.gate_history_entry_sha256 mismatch",
        )
    if decision.get("critic_source_binding") != binding:
        raise BridgeError(
            "ledger_inconsistent",
            f"history[{index}].decision.critic_source_binding does not bind critic binding",
        )
    decision_source_keys = sorted(
        key for key in decision if key.startswith("source_") and key != "source_proposal_sha256"
    )
    if decision_source_keys:
        raise BridgeError(
            "ledger_inconsistent",
            f"history[{index}].decision unknown source_* provenance fields {decision_source_keys}",
        )
    evidence = decision.get("evidence")
    if not isinstance(evidence, dict):
        raise BridgeError(
            "ledger_inconsistent", f"history[{index}].decision.evidence source binding is required"
        )
    if evidence.get("source_binding") != binding:
        raise BridgeError(
            "ledger_inconsistent",
            f"history[{index}].decision.evidence.source_binding does not bind binding",
        )
    expected_domains = {
        "critic_record_body_sha256": source_info["body_hash"],
        "critic_record_envelope_sha256": source_info["full_hash"],
        "gate_proposal_sha256": gate_sha,
        "gate_history_entry_sha256": history_sha,
    }
    if evidence.get("hash_domains") != expected_domains:
        raise BridgeError(
            "ledger_inconsistent", f"history[{index}].decision.evidence.hash_domains mismatch"
        )
    evidence_source_keys = {
        key for key in evidence if key.startswith("source_") and key != "source_binding"
    }
    unknown_evidence = sorted(
        evidence_source_keys - (_EVIDENCE_SOURCE_KEYS | {"source_proposal_id"})
    )
    if unknown_evidence:
        raise BridgeError(
            "ledger_inconsistent",
            f"history[{index}].decision.evidence unknown source_* fields {unknown_evidence}",
        )
    missing_evidence = sorted(_EVIDENCE_SOURCE_KEYS - evidence_source_keys)
    if missing_evidence:
        raise BridgeError(
            "ledger_inconsistent",
            f"history[{index}].decision.evidence missing source fields {missing_evidence}",
        )
    for key in evidence_source_keys:
        if evidence[key] != binding[key]:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}].decision.evidence.{key} does not bind binding",
            )


def _validate_gate_entry_semantics(entry: Mapping[str, Any], index: int) -> None:
    """MR-7: reject contradictory accepted-gate decision/payload/critic metadata.

    The full entry remains hash-bound by gate_decision_sha256; this separately
    fails closed when decision.accepted/gate, payload hashes, proposal hashes,
    critic_record id/hash, critic_record output hash, source proposal hash or
    accepted_changes contradict the entry or each other.
    """
    accepted = entry.get("accepted")
    is_accepted_gate = accepted is True and "gate" in entry
    if is_accepted_gate:
        gate_obj = entry.get("gate")
        if not isinstance(gate_obj, dict) or gate_obj.get("accepted") is not True:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] accepted gate entry requires accepted gate object",
            )
        if not isinstance(entry.get("payload"), dict):
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] accepted gate entry requires payload object",
            )
        if not isinstance(entry.get("accepted_changes"), dict):
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] accepted gate entry requires accepted_changes object",
            )
        if not isinstance(entry.get("critic_record"), dict):
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] accepted gate entry requires production critic_record object",
            )
        decision_obj = entry.get("decision")
        if not isinstance(decision_obj, dict):
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] accepted gate entry requires decision object",
            )
        if decision_obj.get("stage") != "gate":
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] accepted decision.stage must be gate",
            )
        if "accepted" in decision_obj and decision_obj["accepted"] is not True:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] accepted decision.accepted must be true",
            )
        if "revision" in decision_obj and decision_obj["revision"] != entry.get("revision"):
            raise BridgeError("ledger_inconsistent", f"history[{index}] decision.revision mismatch")
        if "gate" in decision_obj and decision_obj["gate"] != gate_obj:
            raise BridgeError(
                "ledger_inconsistent", f"history[{index}] decision.gate differs from entry gate"
            )
        if not isinstance(decision_obj.get("payload"), dict):
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] accepted decision requires payload object",
            )
        if not isinstance(decision_obj.get("critic_record"), dict):
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] accepted decision requires critic_record object",
            )
        critic_obj = entry.get("critic_record")
        direct_shape = (
            isinstance(critic_obj, dict)
            and isinstance(critic_obj.get("proposal_sha256"), str)
            and critic_obj.get("proposal_sha256") != entry.get("proposal_sha256")
        )
        required_decision_fields = ["source_proposal_sha256"]
        if not direct_shape:
            # Gate-bound/#497 envelopes keep strict critic_record id/hash bindings;
            # authentic #484 11a9627f direct merged-loop decisions omit them.
            required_decision_fields.extend(["critic_record_id", "critic_record_sha256"])
        for required_field in required_decision_fields:
            if required_field not in decision_obj:
                raise BridgeError(
                    "ledger_inconsistent",
                    f"history[{index}] accepted decision requires {required_field}",
                )
    if "payload" in entry and "proposal_sha256" in entry:
        if _sha256_json(entry["payload"]) != entry["proposal_sha256"]:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] entry proposal_sha256 does not bind payload",
            )
    critic = entry.get("critic_record")
    if critic is not None and not isinstance(critic, dict):
        raise BridgeError("invalid_ledger", f"history[{index}].critic_record must be an object")
    decision = entry.get("decision")
    if decision is None:
        if isinstance(critic, dict):
            _validate_critic_record_binding(critic, entry, index)
        return
    if not isinstance(decision, dict):
        raise BridgeError("invalid_ledger", f"history[{index}].decision must be an object")
    if "accepted" in decision and decision["accepted"] is not accepted:
        raise BridgeError(
            "ledger_inconsistent",
            f"history[{index}] decision.accepted does not match entry/gate accepted",
        )
    if "gate" in decision:
        dgate = decision["gate"]
        if not isinstance(dgate, dict):
            raise BridgeError("invalid_ledger", f"history[{index}].decision.gate must be object")
        if "accepted" in dgate and dgate["accepted"] is not accepted:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] decision.gate.accepted does not match entry accepted",
            )
    if "revision" in decision and decision["revision"] != entry.get("revision"):
        raise BridgeError("ledger_inconsistent", f"history[{index}] decision.revision mismatch")
    if "stage" in decision:
        if decision["stage"] not in {"gate", "critic", "merge"}:
            raise BridgeError("ledger_inconsistent", f"history[{index}] decision.stage invalid")
        if accepted and decision["stage"] != "gate":
            raise BridgeError(
                "ledger_inconsistent", f"history[{index}] accepted decision stage must be gate"
            )
    if "accepted_changes" in decision and decision["accepted_changes"] != entry.get(
        "accepted_changes"
    ):
        raise BridgeError(
            "ledger_inconsistent", f"history[{index}] decision.accepted_changes mismatch"
        )
    if "payload" in decision:
        payload = decision["payload"]
        if "payload_sha256" in decision and _sha256_json(payload) != decision["payload_sha256"]:
            raise BridgeError(
                "ledger_inconsistent", f"history[{index}] decision.payload_sha256 mismatch"
            )
        if "payload" not in entry or entry["payload"] != payload:
            raise BridgeError(
                "ledger_inconsistent", f"history[{index}] decision.payload differs from entry"
            )
    elif "payload_sha256" in decision:
        raise BridgeError(
            "ledger_inconsistent", f"history[{index}] decision.payload_sha256 without payload"
        )
    if "critic_record" in decision:
        dcritic = decision["critic_record"]
        if not isinstance(dcritic, dict):
            raise BridgeError(
                "invalid_ledger", f"history[{index}].decision.critic_record must be object"
            )
        if "critic_record" not in entry or entry["critic_record"] != dcritic:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] decision.critic_record differs from entry critic_record",
            )
    if critic is None and isinstance(decision.get("critic_record"), dict):
        critic = decision["critic_record"]
    if isinstance(critic, dict):
        _validate_critic_record_binding(critic, entry, index)
        if is_accepted_gate:
            _validate_production_critic_record(critic, index)
            _validate_critic_source_binding(
                critic,
                entry,
                decision,
                index,
                critic_proposal_sha=critic.get("proposal_sha256", ""),
                gate_bound=critic.get("proposal_sha256") == entry.get("proposal_sha256"),
            )
    if "critic_record_id" in decision:
        cid = decision["critic_record_id"]
        if not isinstance(cid, str) or not _HEX64.fullmatch(cid):
            raise BridgeError(
                "ledger_inconsistent", f"history[{index}] decision.critic_record_id invalid"
            )
        if not isinstance(critic, dict) or critic.get("record_id") != cid:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] decision.critic_record_id does not bind critic_record.record_id",
            )
    if "critic_record_sha256" in decision:
        csha = decision["critic_record_sha256"]
        if not isinstance(csha, str) or not _HEX64.fullmatch(csha):
            raise BridgeError(
                "ledger_inconsistent", f"history[{index}] decision.critic_record_sha256 invalid"
            )
        if not isinstance(critic, dict) or _sha256_json(critic) != csha:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] decision.critic_record_sha256 does not bind critic_record",
            )
    if "source_proposal_sha256" in decision:
        source = decision["source_proposal_sha256"]
        if not isinstance(source, str) or not _HEX64.fullmatch(source):
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] decision.source_proposal_sha256 invalid",
            )
        if not isinstance(critic, dict) or critic.get("proposal_sha256") != source:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] decision.source_proposal_sha256 does not bind "
                "critic_record.proposal_sha256",
            )


def _validate_critic_record_binding(
    critic: Mapping[str, Any], entry: Mapping[str, Any], index: int
) -> None:
    if "record_id" in critic:
        rid = critic["record_id"]
        if not isinstance(rid, str) or not _HEX64.fullmatch(rid):
            raise BridgeError("ledger_inconsistent", f"history[{index}] critic record_id invalid")
    if "proposal_sha256" in critic:
        _require_hex64(
            critic["proposal_sha256"],
            f"history[{index}].critic_record.proposal_sha256",
            "ledger_inconsistent",
        )
    if "output" in critic:
        out_sha = critic.get("output_sha256")
        if not isinstance(out_sha, str) or _sha256_json(critic["output"]) != out_sha:
            raise BridgeError(
                "ledger_inconsistent",
                f"history[{index}] critic_record.output_sha256 does not bind output",
            )
    if "output_sha256" in critic:
        _require_hex64(
            critic["output_sha256"],
            f"history[{index}].critic_record.output_sha256",
            "ledger_inconsistent",
        )


# ---------------------------------------------------------------------------
# gate ledger validation / gate decisions
# ---------------------------------------------------------------------------


def ledger_sha256(ledger: Mapping[str, Any]) -> str:
    """Canonical SHA-256 of a gate ledger document."""
    if not isinstance(ledger, Mapping):
        raise BridgeError("invalid_ledger", "ledger must be an object")
    return _sha256_json(ledger)


def _history_entry_kind(entry: Mapping[str, Any]) -> str:
    """Classify a ledger history entry: gate-evaluated vs record_rejection."""
    if "gate" in entry:
        return "gate"
    if "stage" in entry or "payload" in entry:
        return "rejection"
    return "unknown"


def _validate_ledger(ledger: Any) -> dict[str, Any]:
    if not isinstance(ledger, dict):
        raise BridgeError("invalid_ledger", "ledger must be an object")
    _reject_ledger_hidden_truth(ledger)
    required = {
        "schema_version",
        "ledger_id",
        "revision",
        "active_skills",
        "retired_skills",
        "history",
    }
    missing = required - set(ledger)
    if missing:
        raise BridgeError("invalid_ledger", f"missing ledger keys: {sorted(missing)}")
    schema = ledger["schema_version"]
    if isinstance(schema, bool) or not isinstance(schema, int) or schema < LEDGER_SCHEMA_VERSION:
        raise BridgeError("invalid_ledger", "unsupported ledger schema_version")
    _require_slug(ledger["ledger_id"], "ledger_id", "invalid_ledger")
    revision = _require_int(ledger["revision"], "revision", "invalid_ledger")
    for key in ("active_skills", "retired_skills", "history"):
        if not isinstance(ledger[key], list):
            raise BridgeError("invalid_ledger", f"{key} must be a list")
    if "revoked_skills" in ledger and not isinstance(ledger["revoked_skills"], list):
        raise BridgeError("invalid_ledger", "revoked_skills must be a list")
    history_revisions: set[int] = set()
    for index, entry in enumerate(ledger["history"]):
        if not isinstance(entry, dict):
            raise BridgeError("invalid_ledger", f"history[{index}] must be an object")
        entry_rev = _require_int(
            entry.get("revision"), f"history[{index}].revision", "invalid_ledger", minimum=1
        )
        if entry_rev in history_revisions:
            raise BridgeError("duplicate_history_revision", f"revision {entry_rev}")
        history_revisions.add(entry_rev)
        if entry_rev > revision:
            raise BridgeError(
                "invalid_ledger", f"history revision {entry_rev} exceeds ledger revision {revision}"
            )
        accepted = entry.get("accepted")
        if not isinstance(accepted, bool):
            raise BridgeError("invalid_ledger", f"history[{index}].accepted must be boolean")
        _require_hex64(
            entry.get("proposal_sha256"), f"history[{index}].proposal_sha256", "invalid_ledger"
        )
        _require_str(entry.get("heldout_id"), f"history[{index}].heldout_id", "invalid_ledger")
        reasons = entry.get("reasons")
        if not isinstance(reasons, list) or not all(
            isinstance(reason, str) and reason for reason in reasons
        ):
            raise BridgeError(
                "invalid_ledger", f"history[{index}].reasons must be a list of strings"
            )
        kind = _history_entry_kind(entry)
        if kind == "gate":
            gate = entry.get("gate")
            if not isinstance(gate, dict):
                raise BridgeError("invalid_ledger", f"history[{index}].gate must be an object")
            if "accepted" in gate and gate["accepted"] is not accepted:
                raise BridgeError("ledger_inconsistent", f"history[{index}] accepted/gate mismatch")
            for rate_key in ("baseline_rate", "candidate_rate"):
                if rate_key not in entry:
                    raise BridgeError("invalid_ledger", f"history[{index}].{rate_key} required")
                rate = entry[rate_key]
                if rate is not None and (
                    isinstance(rate, bool) or not isinstance(rate, (int, float))
                ):
                    raise BridgeError("invalid_ledger", f"history[{index}].{rate_key} invalid")
            for key, value_type in (
                ("decision", dict),
                ("critic_record", dict),
                ("retired", list),
                ("attribution", dict),
                ("participation", dict),
            ):
                if key in entry and not isinstance(entry[key], value_type):
                    raise BridgeError("invalid_ledger", f"history[{index}].{key} type invalid")
            if accepted:
                accepted_changes = entry.get("accepted_changes")
                if not isinstance(accepted_changes, dict):
                    raise BridgeError(
                        "invalid_ledger", f"history[{index}].accepted_changes must be an object"
                    )
                hypotheses = accepted_changes.get("hypotheses")
                if not isinstance(hypotheses, list) or not all(
                    isinstance(skill_id, str) and skill_id for skill_id in hypotheses
                ):
                    raise BridgeError(
                        "invalid_ledger", f"history[{index}].accepted_changes.hypotheses invalid"
                    )
                if len(set(hypotheses)) != len(hypotheses):
                    raise BridgeError(
                        "invalid_ledger", f"history[{index}].accepted_changes.hypotheses duplicate"
                    )
                if "routes" in accepted_changes and not isinstance(
                    accepted_changes["routes"], list
                ):
                    raise BridgeError(
                        "invalid_ledger", f"history[{index}].accepted_changes.routes invalid"
                    )
            else:
                if "accepted_changes" in entry:
                    raise BridgeError(
                        "invalid_ledger",
                        f"history[{index}].accepted_changes is invalid on a rejected gate entry",
                    )
            _validate_gate_entry_semantics(entry, index)
        elif kind == "rejection":
            # #484 record_rejection: critic/merge fail-closed record, no gate object.
            if accepted is not False:
                raise BridgeError(
                    "invalid_ledger", f"history[{index}] rejection must be accepted=false"
                )
            allowed = {
                "revision",
                "heldout_id",
                "accepted",
                "stage",
                "reasons",
                "baseline_rate",
                "candidate_rate",
                "proposal_sha256",
                "payload",
                "critic_record",
            }
            extra = set(entry) - allowed
            if extra:
                raise BridgeError(
                    "invalid_ledger",
                    f"history[{index}] rejection has disallowed keys {sorted(extra)}",
                )
            if "stage" not in entry:
                raise BridgeError("invalid_ledger", f"history[{index}].stage required")
            _require_str(entry.get("stage"), f"history[{index}].stage", "invalid_ledger")
            if "payload" not in entry:
                raise BridgeError("invalid_ledger", f"history[{index}].payload required")
            if entry.get("baseline_rate") is not None or entry.get("candidate_rate") is not None:
                raise BridgeError(
                    "invalid_ledger", f"history[{index}] rejection rates must be null"
                )
            if not reasons:
                raise BridgeError(
                    "invalid_ledger", f"history[{index}] rejection reasons must be non-empty"
                )
            if "critic_record" in entry and not isinstance(entry["critic_record"], dict):
                raise BridgeError(
                    "invalid_ledger", f"history[{index}].critic_record must be an object"
                )
            if _sha256_json(entry["payload"]) != entry["proposal_sha256"]:
                raise BridgeError(
                    "invalid_ledger",
                    f"history[{index}] rejection proposal_sha256 does not bind payload",
                )
        else:
            raise BridgeError(
                "invalid_ledger",
                f"history[{index}] must be gate-evaluated (gate) or "
                "record_rejection (stage/payload)",
            )
    sorted_revisions = sorted(history_revisions)
    if sorted_revisions != list(range(1, revision + 1)):
        raise BridgeError(
            "invalid_ledger",
            f"history revisions must be contiguous 1..{revision}, got {sorted_revisions}",
        )
    for index, entry in enumerate(ledger["active_skills"]):
        if not isinstance(entry, dict):
            raise BridgeError("invalid_ledger", f"active_skills[{index}] must be an object")
        _require_slug(entry.get("id"), f"active_skills[{index}].id", "invalid_ledger")
    for index, entry in enumerate(ledger["retired_skills"]):
        if not isinstance(entry, dict):
            raise BridgeError("invalid_ledger", f"retired_skills[{index}] must be an object")
        _require_slug(entry.get("id"), f"retired_skills[{index}].id", "invalid_ledger")
    if "revoked_skills" in ledger:
        for index, entry in enumerate(ledger["revoked_skills"]):
            if not isinstance(entry, dict):
                raise BridgeError("invalid_ledger", f"revoked_skills[{index}] must be an object")
            _require_slug(entry.get("id"), f"revoked_skills[{index}].id", "invalid_ledger")
    for entry in ledger["history"]:
        for skill_id in entry.get("retired", []):
            if not isinstance(skill_id, str) or not skill_id:
                raise BridgeError("invalid_ledger", "history retired skill id invalid")
    return ledger


def _skill_provenance_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Full merged-skill provenance fields, excluding mutable lifecycle bookkeeping."""
    return {key: value for key, value in entry.items() if key not in {"status", "retired_revision"}}


def _merged_skill_entries(
    ledger_doc: Mapping[str, Any], revision: int, hypotheses: Sequence[str]
) -> list[dict[str, Any]]:
    """Full merged-skill provenance for an accepted revision (active or later-retired)."""
    wanted = set(hypotheses)
    collected: dict[str, dict[str, Any]] = {}
    for collection in (ledger_doc["active_skills"], ledger_doc["retired_skills"]):
        for entry in collection:
            skill_id = entry.get("id")
            if skill_id not in wanted or entry.get("added_revision") != revision:
                continue
            if skill_id in collected:
                raise BridgeError("ledger_inconsistent", f"duplicate merged skill entry {skill_id}")
            collected[skill_id] = _skill_provenance_entry(entry)
    missing = sorted(wanted - set(collected))
    if missing:
        raise BridgeError(
            "ledger_inconsistent", f"accepted hypotheses lack merged skill entries: {missing}"
        )
    return [collected[skill_id] for skill_id in sorted(collected)]


def _skill_gate_decision_ref(skill_id: str) -> str:
    return "gate-decision-" + skill_id


def _skill_gate_decision_artifact_bytes(
    skill: Mapping[str, Any], source_snapshot_sha256: str
) -> bytes:
    """Canonical SkillGateDecisionV1 evidence artifact bytes for one accepted skill.

    #487 requires every accepted skill to hash-bind a canonical gate decision
    artifact; this is distinct from the bridge provenance hash returned by
    gate_decision_sha256(ledger, revision).
    """
    payload = {
        "kind": canonical.SKILL_GATE_DECISION_KIND,
        "schema_version": 1,
        "skill_id": skill["skill_id"],
        "defect_class": skill["defect_class"],
        "binary_sha256": skill["binary_sha256"],
        "contract_sha256": skill["contract_sha256"],
        "source_snapshot_sha256": source_snapshot_sha256,
        "source_episode_ids": sorted(skill["source_episode_ids"]),
        "decision": "accepted",
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def gate_decision_sha256(ledger: Mapping[str, Any], revision: int) -> str:
    """SHA-256 binding full accepted history entry + merged-skill provenance.

    Binds the complete accepted history entry (gate, revision, heldout_id,
    proposal_sha256, accepted_changes, decision/critic_record/payload and any
    other fields) plus the full active/retired merged-skill entries for that
    revision (including source_ids/evidence/failure_signature/signature_sha256/
    support/variants/scope). Non-gate record_rejection entries are never
    accepted decisions and fail closed here.
    """
    ledger_doc = _validate_ledger(dict(ledger))
    revision = _require_int(revision, "revision", "invalid_ledger", minimum=1)
    entry = next((item for item in ledger_doc["history"] if item.get("revision") == revision), None)
    if entry is None:
        raise BridgeError("unapproved_skill", f"no gate history at revision {revision}")
    if _history_entry_kind(entry) != "gate":
        raise BridgeError(
            "unapproved_skill", f"revision {revision} is a rejection record, not an accepted gate"
        )
    if entry.get("accepted") is not True or entry["gate"].get("accepted") is not True:
        raise BridgeError("unapproved_skill", f"gate revision {revision} is not accepted")
    accepted_changes = entry.get("accepted_changes")
    if not isinstance(accepted_changes, dict):
        raise BridgeError("unapproved_skill", f"gate revision {revision} has no accepted_changes")
    hypotheses = accepted_changes.get("hypotheses")
    if not isinstance(hypotheses, list):
        raise BridgeError("unapproved_skill", f"gate revision {revision} has no hypotheses")
    merged_skills = _merged_skill_entries(ledger_doc, revision, hypotheses)
    decision = {
        "domain": "evolve-gate-decision-v2",
        "ledger_id": ledger_doc["ledger_id"],
        "revision": revision,
        "history_entry": entry,
        "merged_skills": merged_skills,
    }
    return _sha256_json(decision)


def _skill_provenance_digest(
    ledger_doc: Mapping[str, Any], accepted: Mapping[str, Mapping[str, Any]]
) -> str:
    payload = {
        "domain": "evolve-merged-skill-provenance-v1",
        "skills": {skill_id: accepted[skill_id]["skill_entry"] for skill_id in sorted(accepted)},
    }
    return _sha256_json(payload)


def _resolve_active_skills(
    ledger: Mapping[str, Any],
) -> tuple[dict[str, dict[str, Any]], list[dict[str, str]], dict[str, str]]:
    retired_ids = {entry["id"] for entry in ledger["retired_skills"]}
    revoked_ids = {entry["id"] for entry in ledger.get("revoked_skills") or []}
    history_retired: set[str] = set()
    rejected_history_ids: set[str] = set()
    for entry in ledger["history"]:
        for skill_id in entry.get("retired", []):
            history_retired.add(skill_id)
        if entry.get("accepted") is False and _history_entry_kind(entry) == "gate":
            for skill_id in entry.get("retired", []):
                rejected_history_ids.add(skill_id)
    excluded: dict[str, str] = {}
    for skill_id in retired_ids:
        excluded.setdefault(skill_id, "retired")
    for skill_id in revoked_ids:
        excluded.setdefault(skill_id, "revoked")
    for skill_id in history_retired:
        excluded.setdefault(skill_id, "retired")
    for skill_id in rejected_history_ids:
        excluded.setdefault(skill_id, "rejected")
    active_entries: dict[str, dict[str, Any]] = {}
    for entry in ledger["active_skills"]:
        skill_id = entry["id"]
        status = entry.get("status")
        if status != "active":
            reason = status if status in {"retired", "revoked", "rejected"} else "inactive"
            excluded.setdefault(skill_id, str(reason))
            continue
        if skill_id in active_entries:
            raise BridgeError("duplicate_skill", skill_id)
        active_entries[skill_id] = entry
    accepted: dict[str, dict[str, Any]] = {}
    gate_hashes: dict[str, str] = {}
    history_by_revision = {entry["revision"]: entry for entry in ledger["history"]}
    for skill_id in sorted(active_entries):
        entry = active_entries[skill_id]
        if skill_id in excluded:
            excluded.setdefault(skill_id, "retired")
            continue
        added_revision = entry.get("added_revision")
        if (
            isinstance(added_revision, bool)
            or not isinstance(added_revision, int)
            or added_revision < 1
        ):
            raise BridgeError("invalid_skill", f"{skill_id}: added_revision invalid")
        if added_revision > ledger["revision"]:
            raise BridgeError(
                "stale_ledger_revision", f"{skill_id}: added_revision exceeds ledger revision"
            )
        history_entry = history_by_revision.get(added_revision)
        if history_entry is None:
            raise BridgeError("unapproved_skill", f"{skill_id}: no accepted gate history")
        if _history_entry_kind(history_entry) != "gate":
            raise BridgeError(
                "unapproved_skill",
                f"{skill_id}: revision {added_revision} is a rejection record, "
                "not an accepted gate",
            )
        if (
            history_entry.get("accepted") is not True
            or history_entry["gate"].get("accepted") is not True
        ):
            raise BridgeError(
                "unapproved_skill", f"{skill_id}: gate revision {added_revision} is not accepted"
            )
        accepted_changes = history_entry.get("accepted_changes")
        hypotheses = (
            accepted_changes.get("hypotheses") if isinstance(accepted_changes, dict) else None
        )
        if not isinstance(hypotheses, list) or skill_id not in hypotheses:
            raise BridgeError("unapproved_skill", f"{skill_id}: not in accepted_changes.hypotheses")
        for later in ledger["history"]:
            if (
                later.get("revision", 0) > added_revision
                and _history_entry_kind(later) == "gate"
                and skill_id in later.get("retired", [])
            ):
                excluded.setdefault(skill_id, "retired")
        if skill_id in excluded:
            continue
        defect = _require_slug(
            entry.get("defect_class"), f"{skill_id}.defect_class", "invalid_skill"
        )
        precondition = _require_str(
            entry.get("precondition"), f"{skill_id}.precondition", "invalid_skill"
        )
        behavior = _require_str(
            entry.get("behavior_change"), f"{skill_id}.behavior_change", "invalid_skill"
        )
        contract = _require_hex64(
            entry.get("contract_sha256"), f"{skill_id}.contract_sha256", "skill_scope_required"
        )
        binary = _require_hex64(
            entry.get("binary_sha256"), f"{skill_id}.binary_sha256", "skill_scope_required"
        )
        gate_hash = gate_decision_sha256(ledger, added_revision)
        accepted[skill_id] = {
            "skill_id": skill_id,
            "defect_class": defect,
            "precondition": precondition,
            "behavior_change": behavior,
            "added_revision": added_revision,
            "contract_sha256": contract,
            "binary_sha256": binary,
            "skill_entry": _skill_provenance_entry(entry),
        }
        gate_hashes[skill_id] = gate_hash
    excluded_list = [
        {"skill_id": skill_id, "reason": excluded[skill_id]} for skill_id in sorted(excluded)
    ]
    return accepted, excluded_list, gate_hashes


# ---------------------------------------------------------------------------
# bridge build: ledger + source snapshot -> canonical snapshot + library
# ---------------------------------------------------------------------------


def _apply_bridge_lineage(
    document: Mapping[str, Any],
    *,
    expected_ledger_sha256: str | None,
    expected_ledger_revision: int | None,
    expected_skill_provenance_sha256: str | None = None,
) -> dict[str, Any]:
    provenance = document.get("provenance")
    if not isinstance(provenance, Mapping):
        raise BridgeError("invalid_bridge_document", "provenance missing")
    if provenance.get("source_kind") != BRIDGE_SOURCE_KIND:
        raise BridgeError("invalid_bridge_document", "source_kind is not the ledger-memory bridge")
    source_sha = _require_hex64(
        provenance.get("source_sha256"), "provenance.source_sha256", "invalid_bridge_document"
    )
    builder = provenance.get("builder")
    match = _BUILDER_RE.fullmatch(builder) if isinstance(builder, str) else None
    if match is None:
        raise BridgeError(
            "invalid_bridge_document",
            "provenance.builder missing ledger revision or merged-skill provenance digest",
        )
    revision = int(match.group(1))
    provider_digest = match.group(2)
    if expected_ledger_sha256 is not None:
        wanted = _require_hex64(expected_ledger_sha256, "expected_ledger_sha256", "invalid_field")
        if wanted != source_sha:
            raise BridgeError("ledger_hash_mismatch", f"expected {wanted}, bound {source_sha}")
    if expected_ledger_revision is not None:
        wanted_rev = _require_int(
            expected_ledger_revision, "expected_ledger_revision", "invalid_field", minimum=0
        )
        if wanted_rev != revision:
            raise BridgeError(
                "stale_ledger_revision", f"expected rev {wanted_rev}, bound rev {revision}"
            )
    if expected_skill_provenance_sha256 is not None:
        wanted_prov = _require_hex64(
            expected_skill_provenance_sha256,
            "expected_skill_provenance_sha256",
            "invalid_field",
        )
        if wanted_prov != provider_digest:
            raise BridgeError(
                "skill_provenance_mismatch",
                f"expected skill provenance {wanted_prov}, bound {provider_digest}",
            )
    return {
        "ledger_sha256": source_sha,
        "ledger_revision": revision,
        "skill_provenance_sha256": provider_digest,
    }


def verify_bridge_lineage(
    snapshot: Mapping[str, Any],
    *,
    skill_library: Mapping[str, Any] | None = None,
    evidence: Mapping[str, bytes] | None = None,
    skill_evidence: Mapping[str, bytes] | None = None,
    expected_ledger_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_skill_provenance_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify canonical bridge snapshot/library provenance and ledger/hash/skill provenance."""
    if not isinstance(snapshot, Mapping):
        raise BridgeError("invalid_bridge_document", "snapshot must be an object")
    if snapshot.get("kind") == canonical.LEGACY_SNAPSHOT_KIND:
        raise BridgeError("legacy_not_canonical_authority", "legacy kind is not canonical")
    if snapshot.get("kind") != canonical.SNAPSHOT_KIND:
        raise BridgeError(
            "invalid_bridge_document", "snapshot kind is not canonical ExperienceMemorySnapshotV1"
        )
    try:
        canonical.validate_experience_memory_snapshot(snapshot, evidence=evidence)
    except canonical.ExperienceMemoryError as exc:
        raise BridgeError("invalid_bridge_document", f"{exc.code}: {exc.detail}") from exc
    lineage = _apply_bridge_lineage(
        snapshot,
        expected_ledger_sha256=expected_ledger_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_skill_provenance_sha256=expected_skill_provenance_sha256,
    )
    if skill_library is not None:
        if (
            not isinstance(skill_library, Mapping)
            or skill_library.get("kind") != canonical.SKILL_LIBRARY_KIND
        ):
            raise BridgeError("skill_library_mismatch", "canonical SkillLibraryV1 required")
        try:
            canonical.validate_skill_library(
                skill_library, evidence=skill_evidence, source_snapshot=snapshot
            )
        except canonical.ExperienceMemoryError as exc:
            raise BridgeError("skill_library_mismatch", f"{exc.code}: {exc.detail}") from exc
        lib_lineage = _apply_bridge_lineage(
            skill_library,
            expected_ledger_sha256=expected_ledger_sha256,
            expected_ledger_revision=expected_ledger_revision,
            expected_skill_provenance_sha256=expected_skill_provenance_sha256,
        )
        if lib_lineage != lineage:
            raise BridgeError(
                "skill_library_mismatch", "library ledger binding differs from snapshot"
            )
        if skill_library.get("source_snapshot_sha256") != snapshot.get("snapshot_sha256"):
            raise BridgeError(
                "skill_library_mismatch", "library source snapshot differs from snapshot"
            )
    return {
        **lineage,
        "snapshot_sha256": snapshot.get("snapshot_sha256"),
        "skill_library_sha256": skill_library.get("library_sha256")
        if isinstance(skill_library, Mapping)
        else None,
    }


def _validate_source_snapshot(
    source_snapshot: Any,
    source_evidence: Any,
    *,
    expected_source_snapshot_sha256: str | None,
) -> dict[str, Any]:
    if not isinstance(source_snapshot, Mapping):
        raise BridgeError("invalid_source_snapshot", "source_snapshot must be an object")
    if source_snapshot.get("kind") == canonical.LEGACY_SNAPSHOT_KIND:
        raise BridgeError(
            "legacy_not_canonical_authority", "legacy source memory is not canonical authority"
        )
    if source_snapshot.get("kind") != canonical.SNAPSHOT_KIND:
        raise BridgeError(
            "invalid_source_snapshot",
            "source_snapshot must be canonical ExperienceMemorySnapshotV1",
        )
    if not isinstance(source_evidence, Mapping):
        raise BridgeError("invalid_source_snapshot", "source_evidence must be supplied")
    try:
        canonical.validate_experience_memory_snapshot(source_snapshot, evidence=source_evidence)
    except canonical.ExperienceMemoryError as exc:
        raise BridgeError("invalid_source_snapshot", f"{exc.code}: {exc.detail}") from exc
    if expected_source_snapshot_sha256 is not None:
        wanted = _require_hex64(
            expected_source_snapshot_sha256, "expected_source_snapshot_sha256", "invalid_field"
        )
        if wanted != source_snapshot["snapshot_sha256"]:
            raise BridgeError("source_snapshot_mismatch", "source snapshot hash mismatch")
    return dict(source_snapshot)


def _validate_bindings(
    accepted: Mapping[str, Mapping[str, Any]],
    skill_bindings: Any,
    source: Mapping[str, Any],
    source_evidence: Mapping[str, bytes],
    gate_hashes: Mapping[str, str],
    expected_gate_hashes: Mapping[str, str] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], dict[str, Any]]:
    if not isinstance(skill_bindings, Mapping):
        raise BridgeError("skill_binding_required", "skill_bindings must map each active skill")
    if set(skill_bindings) != set(accepted):
        missing = sorted(set(accepted) - set(skill_bindings))
        extra = sorted(set(skill_bindings) - set(accepted))
        raise BridgeError(
            "skill_binding_mismatch",
            f"skill_bindings must cover exactly active skills (missing={missing}, extra={extra})",
        )
    if expected_gate_hashes is not None:
        if not isinstance(expected_gate_hashes, Mapping) or set(expected_gate_hashes) != set(
            accepted
        ):
            raise BridgeError(
                "gate_decision_mismatch", "expected gate hashes must cover active skills"
            )
    episodes_by_id = {episode["episode_id"]: episode for episode in source["episodes"]}
    train_by_case = {case["case_id"]: case for case in source["train_cases"]}
    skills: list[dict[str, Any]] = []
    selected_episode_ids: set[str] = set()
    episode_skills: dict[str, set[str]] = {}
    skill_evidence_refs: dict[str, list[str]] = {}
    allowed_binding_keys = {
        "binary_sha256",
        "contract_sha256",
        "source_episode_ids",
        "evidence_refs",
        "gate_decision_sha256",
    }
    for skill_id in sorted(accepted):
        skill = accepted[skill_id]
        binding = skill_bindings[skill_id]
        if not isinstance(binding, Mapping):
            raise BridgeError("skill_binding_required", f"{skill_id}: binding must be an object")
        if set(binding) - allowed_binding_keys:
            raise BridgeError(
                "skill_binding_mismatch",
                f"{skill_id}: unknown binding keys {sorted(set(binding) - allowed_binding_keys)}",
            )
        binary = _require_hex64(
            binding.get("binary_sha256"), f"{skill_id}.binary_sha256", "skill_binding_mismatch"
        )
        contract = _require_hex64(
            binding.get("contract_sha256"), f"{skill_id}.contract_sha256", "skill_binding_mismatch"
        )
        if skill["binary_sha256"] != binary or skill["contract_sha256"] != contract:
            raise BridgeError(
                "skill_scope_mismatch",
                f"{skill_id}: active skill scope differs from binding/source scope",
            )
        source_episode_ids = binding.get("source_episode_ids")
        if not isinstance(source_episode_ids, list) or not source_episode_ids:
            raise BridgeError("skill_binding_required", f"{skill_id}: source_episode_ids required")
        clean_episode_ids: list[str] = []
        for episode_id in source_episode_ids:
            clean_episode_ids.append(
                _require_slug(
                    episode_id, f"{skill_id}.source_episode_ids", "skill_binding_mismatch"
                )
            )
        if len(set(clean_episode_ids)) != len(clean_episode_ids):
            raise BridgeError("skill_binding_mismatch", f"{skill_id}: duplicate source_episode_ids")
        for episode_id in clean_episode_ids:
            episode = episodes_by_id.get(episode_id)
            if episode is None:
                raise BridgeError(
                    "skill_binding_mismatch", f"{skill_id}: unknown source episode {episode_id}"
                )
            if (
                episode["binary_sha256"] != binary
                or episode["contract_sha256"] != contract
                or episode["defect_class"] != skill["defect_class"]
            ):
                raise BridgeError(
                    "skill_binding_mismatch", f"{skill_id}: episode scope mismatch {episode_id}"
                )
            case = train_by_case.get(episode["case_id"])
            if case is None:
                raise BridgeError("skill_binding_mismatch", f"{skill_id}: episode case missing")
            selected_episode_ids.add(episode_id)
            episode_skills.setdefault(episode_id, set()).add(skill_id)
        evidence_refs_value = binding.get("evidence_refs")
        if evidence_refs_value is None:
            refs: set[str] = set()
            for episode_id in clean_episode_ids:
                refs.update(episodes_by_id[episode_id]["evidence_refs"])
            clean_refs = sorted(refs)
        else:
            if not isinstance(evidence_refs_value, list) or not evidence_refs_value:
                raise BridgeError("skill_binding_mismatch", f"{skill_id}: evidence_refs invalid")
            clean_refs = []
            for ref in evidence_refs_value:
                clean_refs.append(
                    _require_slug(ref, f"{skill_id}.evidence_refs", "skill_binding_mismatch")
                )
            if len(set(clean_refs)) != len(clean_refs):
                raise BridgeError("skill_binding_mismatch", f"{skill_id}: duplicate evidence_refs")
            clean_refs = sorted(clean_refs)
        missing_refs = [ref for ref in clean_refs if ref not in source_evidence]
        if missing_refs:
            raise BridgeError(
                "evidence_mapping_mismatch", f"{skill_id}: missing evidence {missing_refs}"
            )
        gate_hash = gate_hashes[skill_id]
        if "gate_decision_sha256" in binding:
            supplied = _require_hex64(
                binding["gate_decision_sha256"],
                f"{skill_id}.gate_decision_sha256",
                "gate_decision_mismatch",
            )
            if supplied != gate_hash:
                raise BridgeError(
                    "gate_decision_mismatch", f"{skill_id}: gate_decision_sha256 mismatch"
                )
        if expected_gate_hashes is not None:
            supplied_expected = _require_hex64(
                expected_gate_hashes[skill_id],
                f"expected_gate_decision_sha256[{skill_id}]",
                "gate_decision_mismatch",
            )
            if supplied_expected != gate_hash:
                raise BridgeError(
                    "gate_decision_mismatch", f"{skill_id}: expected gate hash mismatch"
                )
        skill_evidence_refs[skill_id] = clean_refs
        skills.append(
            {
                "skill_id": skill_id,
                "defect_class": skill["defect_class"],
                "binary_sha256": binary,
                "contract_sha256": contract,
                "precondition": skill["precondition"],
                "behavior_change": skill["behavior_change"],
                "source_episode_ids": sorted(clean_episode_ids),
                "evidence_refs": clean_refs,
                "gate_status": "accepted",
                "gate_decision_sha256": gate_hash,
            }
        )
    selected_episodes: list[dict[str, Any]] = []
    selected_case_ids: set[str] = set()
    for episode_id in sorted(selected_episode_ids):
        source_episode = episodes_by_id[episode_id]
        selected_case_ids.add(source_episode["case_id"])
        selected_episodes.append(
            {
                **source_episode,
                "outcome": dict(source_episode["outcome"]),
                "hint": dict(source_episode["hint"]),
                "evidence_refs": list(source_episode["evidence_refs"]),
                "fingerprint_tokens": list(source_episode["fingerprint_tokens"]),
                "skill_ids": sorted(episode_skills.get(episode_id, set())),
            }
        )
    selected_train = [
        {
            **train_by_case[case_id],
            "evidence_refs": list(train_by_case[case_id]["evidence_refs"]),
        }
        for case_id in sorted(selected_case_ids)
    ]
    child_refs: set[str] = set()
    for case in selected_train:
        child_refs.update(case["evidence_refs"])
    for episode in selected_episodes:
        child_refs.update(episode["evidence_refs"])
    child_evidence = {ref: source_evidence[ref] for ref in sorted(child_refs)}
    library_refs: set[str] = set()
    for refs in skill_evidence_refs.values():
        library_refs.update(refs)
    library_evidence = {ref: source_evidence[ref] for ref in sorted(library_refs)}
    return (
        skills,
        library_evidence,
        {
            "train_cases": selected_train,
            "episodes": selected_episodes,
            "evidence": child_evidence,
        },
        {"skill_evidence_refs": skill_evidence_refs, "library_evidence": library_evidence},
    )


def build_canonical_memory_from_ledger(
    ledger: Mapping[str, Any],
    *,
    source_snapshot: Mapping[str, Any],
    source_evidence: Mapping[str, bytes],
    skill_bindings: Mapping[str, Mapping[str, Any]],
    library_id: str,
    snapshot_id: str,
    engine_version: str,
    created_at: str,
    expires_at: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_ledger_sha256: str | None = None,
    expected_source_snapshot_sha256: str | None = None,
    expected_gate_decision_sha256_by_skill: Mapping[str, str] | None = None,
    expected_skill_provenance_sha256: str | None = None,
    parent_snapshot_sha256: str | None = None,
    parent_library_sha256: str | None = None,
    custody: str = "evolve-gate-ledger-bridge",
    store: canonical.ExperienceMemoryStore | None = None,
) -> dict[str, Any]:
    """Build canonical snapshot + SkillLibraryV1 from a verified gate ledger revision."""
    ledger_doc = _validate_ledger(dict(ledger))
    _require_slug(library_id, "library_id")
    _require_slug(snapshot_id, "snapshot_id")
    _require_str(engine_version, "engine_version")
    _require_utc(created_at, "created_at")
    if expires_at is not None:
        _require_utc(expires_at, "expires_at")
        if expires_at <= created_at:
            raise BridgeError("invalid_timestamp", "expires_at must be after created_at")
    _require_str(custody, "custody", "invalid_provenance")
    ledger_hash = ledger_sha256(ledger_doc)
    if expected_ledger_sha256 is not None:
        wanted = _require_hex64(expected_ledger_sha256, "expected_ledger_sha256", "invalid_field")
        if wanted != ledger_hash:
            raise BridgeError("ledger_hash_mismatch", f"expected {wanted}, actual {ledger_hash}")
    if expected_ledger_revision is not None:
        wanted_rev = _require_int(
            expected_ledger_revision, "expected_ledger_revision", "invalid_field", minimum=0
        )
        if wanted_rev != ledger_doc["revision"]:
            raise BridgeError(
                "stale_ledger_revision",
                f"expected rev {wanted_rev}, ledger rev {ledger_doc['revision']}",
            )
    revision = ledger_doc["revision"]
    source = _validate_source_snapshot(
        source_snapshot,
        source_evidence,
        expected_source_snapshot_sha256=expected_source_snapshot_sha256,
    )
    accepted, excluded, gate_hashes = _resolve_active_skills(ledger_doc)
    if not accepted:
        raise BridgeError("no_active_skills", "no gate-accepted active skills to bridge")
    skill_prov_digest = _skill_provenance_digest(ledger_doc, accepted)
    if expected_skill_provenance_sha256 is not None:
        wanted_prov = _require_hex64(
            expected_skill_provenance_sha256,
            "expected_skill_provenance_sha256",
            "invalid_field",
        )
        if wanted_prov != skill_prov_digest:
            raise BridgeError(
                "skill_provenance_mismatch",
                f"expected skill provenance {wanted_prov}, actual {skill_prov_digest}",
            )
    rejection_history_revisions = sorted(
        entry["revision"]
        for entry in ledger_doc["history"]
        if _history_entry_kind(entry) == "rejection"
    )
    gate_history_revisions = sorted(
        entry["revision"] for entry in ledger_doc["history"] if _history_entry_kind(entry) == "gate"
    )
    skills, library_evidence, child_payload, extra = _validate_bindings(
        accepted,
        skill_bindings,
        source,
        source_evidence,
        gate_hashes,
        expected_gate_decision_sha256_by_skill,
    )
    builder = f"{BRIDGE_VERSION}:ledger-rev-{revision}:skill-prov-{skill_prov_digest}"
    provenance = {
        "source_kind": BRIDGE_SOURCE_KIND,
        "source_sha256": ledger_hash,
        "builder": builder,
        "custody": custody,
    }
    if parent_snapshot_sha256 is None:
        parent_hash: str | None = source["snapshot_sha256"]
    else:
        parent_hash = _require_hex64(
            parent_snapshot_sha256, "parent_snapshot_sha256", "invalid_field"
        )
    if parent_library_sha256 is not None:
        _require_hex64(parent_library_sha256, "parent_library_sha256", "invalid_field")
    source_policy = source["retrieval_policy"]
    canonical_episodes = []
    for episode in child_payload["episodes"]:
        canonical_episodes.append(episode)
    snapshot = canonical.seal_experience_memory_snapshot(
        snapshot_id=snapshot_id,
        train_cases=child_payload["train_cases"],
        episodes=canonical_episodes,
        evidence=child_payload["evidence"],
        eval_case_ids=source["evaluation_exclusion"]["excluded_case_ids"],
        provenance=provenance,
        engine_version=engine_version,
        created_at=created_at,
        expires_at=expires_at,
        parent_snapshot_sha256=parent_hash,
        cross_binary_similarity_enabled=source_policy["cross_binary_similarity_enabled"],
        preregistration=source_policy["preregistration"],
    )
    # #487 mandatory SkillGateDecisionV1 evidence artifacts: each accepted skill's
    # gate_decision_sha256 is the canonical artifact digest, and the artifact bytes
    # are added to the library evidence under a dedicated evidence_ref.
    canonical_gate_hashes: dict[str, str] = {}
    for skill in skills:
        artifact = _skill_gate_decision_artifact_bytes(skill, snapshot["snapshot_sha256"])
        gate_ref = _skill_gate_decision_ref(skill["skill_id"])
        skill["evidence_refs"] = sorted(set(skill["evidence_refs"]) | {gate_ref})
        artifact_sha = hashlib.sha256(artifact).hexdigest()
        skill["gate_decision_sha256"] = artifact_sha
        library_evidence[gate_ref] = artifact
        extra["skill_evidence_refs"][skill["skill_id"]] = list(skill["evidence_refs"])
        canonical_gate_hashes[skill["skill_id"]] = artifact_sha
    library = canonical.seal_skill_library(
        library_id=library_id,
        skills=skills,
        evidence=library_evidence,
        provenance=provenance,
        engine_version=engine_version,
        created_at=created_at,
        expires_at=expires_at,
        source_snapshot_sha256=snapshot["snapshot_sha256"],
        parent_library_sha256=parent_library_sha256,
        cross_binary_similarity_enabled=source_policy["cross_binary_similarity_enabled"],
        preregistration=source_policy["preregistration"],
        source_snapshot=snapshot,
    )
    idempotent_replay = False
    store_records: dict[str, Any] | None = None
    if store is not None:
        if not isinstance(store, canonical.ExperienceMemoryStore):
            raise BridgeError("invalid_store", "store must be canonical ExperienceMemoryStore")
        snapshot_entries = store.list_snapshots()
        library_entries = store.list_skill_libraries()
        if not any(
            entry["snapshot_sha256"] == source["snapshot_sha256"] for entry in snapshot_entries
        ):
            raise BridgeError("source_snapshot_missing_from_store", source["snapshot_sha256"])
        existing_snapshot = next(
            (
                entry
                for entry in snapshot_entries
                if entry["snapshot_sha256"] == snapshot["snapshot_sha256"]
            ),
            None,
        )
        existing_library = next(
            (
                entry
                for entry in library_entries
                if entry["library_sha256"] == library["library_sha256"]
            ),
            None,
        )
        if existing_snapshot is not None or existing_library is not None:
            if existing_snapshot is None or existing_library is None:
                raise BridgeError("store_inconsistent", "partial bridge output already stored")
            loaded_snapshot = store.load_snapshot_bundle(snapshot["snapshot_sha256"])["snapshot"]
            loaded_library = store.load_skill_library_bundle(library["library_sha256"])["library"]
            if loaded_snapshot != snapshot or loaded_library != library:
                raise BridgeError("duplicate_bridge_output", "stored bridge output differs")
            idempotent_replay = True
            store_records = {
                "snapshot": existing_snapshot,
                "skill_library": existing_library,
            }
        else:
            head_snapshot = store.current_head_snapshot_sha256()
            head_library = store.current_head_skill_library_sha256()
            if head_snapshot != snapshot["parent_snapshot_sha256"]:
                raise BridgeError(
                    "store_parent_mismatch",
                    f"store snapshot head {head_snapshot!r} != bridge parent "
                    f"{snapshot['parent_snapshot_sha256']!r}",
                )
            if head_library != library["parent_library_sha256"]:
                raise BridgeError(
                    "store_parent_mismatch",
                    f"store library head {head_library!r} != bridge parent "
                    f"{library['parent_library_sha256']!r}",
                )
            snapshot_record = store.append_snapshot(snapshot, evidence=child_payload["evidence"])
            try:
                library_record = store.append_skill_library(library, evidence=library_evidence)
            except Exception as exc:  # noqa: BLE001 - fail closed with bridge context
                raise BridgeError(
                    "store_append_failed", f"library append failed after snapshot: {exc}"
                ) from exc
            store_records = {
                "snapshot": snapshot_record,
                "skill_library": library_record,
            }
    snapshot_validation = canonical.validate_experience_memory_snapshot(
        snapshot, evidence=child_payload["evidence"]
    )
    library_validation = canonical.validate_skill_library(
        library, evidence=library_evidence, source_snapshot=snapshot
    )
    return {
        "kind": BRIDGE_REPORT_KIND,
        "authority": AUTHORITY_MODULE,
        "bridge_version": BRIDGE_VERSION,
        "ledger_id": ledger_doc["ledger_id"],
        "ledger_revision": revision,
        "ledger_sha256": ledger_hash,
        "accepted_skill_ids": sorted(accepted),
        "excluded_skills": excluded,
        "gate_decision_sha256_by_skill": dict(sorted(canonical_gate_hashes.items())),
        "gate_provenance_sha256_by_skill": dict(sorted(gate_hashes.items())),
        "gate_history_revisions": gate_history_revisions,
        "rejection_history_revisions": rejection_history_revisions,
        "skill_provenance": {
            skill_id: accepted[skill_id]["skill_entry"] for skill_id in sorted(accepted)
        },
        "skill_provenance_sha256": skill_prov_digest,
        "source_snapshot_sha256": source["snapshot_sha256"],
        "snapshot_sha256": snapshot["snapshot_sha256"],
        "library_sha256": library["library_sha256"],
        "snapshot": snapshot,
        "skill_library": library,
        "snapshot_validation": snapshot_validation,
        "library_validation": library_validation,
        "store_records": store_records,
        "idempotent_replay": idempotent_replay,
        "lineage": {
            "ledger_id": ledger_doc["ledger_id"],
            "ledger_revision": revision,
            "ledger_sha256": ledger_hash,
            "source_snapshot_sha256": source["snapshot_sha256"],
            "source_snapshot_parent_sha256": snapshot["parent_snapshot_sha256"],
            "gate_decision_sha256_by_skill": dict(sorted(canonical_gate_hashes.items())),
            "gate_provenance_sha256_by_skill": dict(sorted(gate_hashes.items())),
            "gate_history_revisions": gate_history_revisions,
            "rejection_history_revisions": rejection_history_revisions,
            "skill_provenance": {
                skill_id: accepted[skill_id]["skill_entry"] for skill_id in sorted(accepted)
            },
            "skill_provenance_sha256": skill_prov_digest,
            "skill_evidence_refs": extra["skill_evidence_refs"],
            "source_snapshot_episodes": sorted(
                {
                    episode_id
                    for episode in source["episodes"]
                    for episode_id in [episode["episode_id"]]
                }
            ),
            "selected_episode_ids": sorted(ep["episode_id"] for ep in child_payload["episodes"]),
        },
        "claims": {
            "s3_complete": False,
            "v2_claim": False,
            "verified": False,
            "memory_retrieved": False,
            "gate_written": False,
            "ledger_written": False,
            "repair_path_modified": False,
            "benchmark_modified": False,
            "store_only_canonical": True,
        },
    }


# ---------------------------------------------------------------------------
# repair hints retrieval / participation proof binding
# ---------------------------------------------------------------------------


def _active_lifecycle(
    document: Mapping[str, Any],
    supplied: Mapping[str, Any] | None,
    effective_now: str,
    document_kind: str,
) -> dict[str, Any]:
    if supplied is not None:
        return dict(supplied)
    document_sha = (
        document.get("snapshot_sha256")
        if document_kind == canonical.SNAPSHOT_KIND
        else document.get("library_sha256")
    )
    return {
        "kind": canonical.LIFECYCLE_KIND,
        "schema_version": 1,
        "document_kind": document_kind,
        "document_sha256": document_sha,
        "status": "active",
        "reason_codes": [],
        "reasons": [],
        "evaluated_at": effective_now,
    }


def _ensure_active(
    document: Mapping[str, Any],
    lifecycle: Mapping[str, Any] | None,
    now: str | None,
) -> None:
    effective_now = _now_utc() if now is None else _require_utc(now, "now", "invalid_timestamp")
    expires = document.get("expires_at")
    if isinstance(expires, str) and effective_now >= expires:
        raise canonical.ExperienceMemoryError("memory_expired", f"expired at {expires}")
    if lifecycle is not None:
        if not isinstance(lifecycle, Mapping):
            raise BridgeError("invalid_lifecycle", "lifecycle must be an object")
        if lifecycle.get("kind") != canonical.LIFECYCLE_KIND:
            raise BridgeError("invalid_lifecycle", "lifecycle kind mismatch")
        if lifecycle.get("document_sha256") != document.get("snapshot_sha256") and lifecycle.get(
            "document_sha256"
        ) != document.get("library_sha256"):
            raise BridgeError("invalid_lifecycle", "lifecycle document hash mismatch")
        if lifecycle.get("status") != "active":
            raise canonical.ExperienceMemoryError(
                "memory_not_active",
                f"status={lifecycle.get('status')} reasons={lifecycle.get('reason_codes')}",
            )


def _participation_proofs(
    snapshot: Mapping[str, Any],
    library: Mapping[str, Any] | None,
    hints: Sequence[Mapping[str, Any]],
    prompt_block: str,
) -> list[dict[str, Any]]:
    block_sha = _sha256_bytes(prompt_block.encode("utf-8")) if prompt_block else None
    proofs: list[dict[str, Any]] = []
    for index, hint in enumerate(hints):
        body = {
            "hint_id": hint.get("hint_id"),
            "hint_type": hint.get("hint_type"),
            "entered_prompt": True,
            "prompt_hint_index": index,
            "canonical_snapshot_sha256": snapshot["snapshot_sha256"],
            "canonical_skill_library_sha256": library["library_sha256"] if library else None,
            "ledger_sha256": snapshot["provenance"]["source_sha256"],
            "canonical_prompt_block_sha256": block_sha,
            "canonical_hint_sha256": _sha256_json(hint),
        }
        proofs.append(
            {
                **body,
                "proof_sha256": _sha256_json(body),
                "legacy_episode_id": hint.get("episode_id")
                if hint.get("hint_type") == "episode"
                else None,
                "legacy_skill_id": hint.get("skill_id")
                if hint.get("hint_type") == "skill"
                else None,
                "claims": {
                    "verified": False,
                    "applied": False,
                    "success": False,
                    "generalisation_claimed": False,
                },
            }
        )
    return proofs


def _repair_hint(hint: Mapping[str, Any]) -> dict[str, Any]:
    if hint.get("hint_type") == "episode":
        outcome = hint.get("outcome") if isinstance(hint.get("outcome"), Mapping) else {}
        return {
            "hint_type": "repair_episode",
            "canonical_hint_id": hint.get("hint_id"),
            "episode_id": hint.get("episode_id"),
            "case_id": hint.get("case_id"),
            "defect_class": hint.get("defect_class"),
            "binary_sha256": hint.get("binary_sha256"),
            "contract_sha256": hint.get("contract_sha256"),
            "lesson": hint.get("lesson"),
            "attention_point": hint.get("attention_point"),
            "outcome": {
                "verified": bool(outcome.get("verified")),
                "failure_class": outcome.get("failure_class"),
                "repair_accepted": bool(outcome.get("repair_accepted")),
            },
            "evidence_refs": list(hint.get("evidence_refs") or []),
            "reasons": list(hint.get("reasons") or []),
        }
    return {
        "hint_type": "repair_skill",
        "canonical_hint_id": hint.get("hint_id"),
        "skill_id": hint.get("skill_id"),
        "defect_class": hint.get("defect_class"),
        "binary_sha256": hint.get("binary_sha256"),
        "contract_sha256": hint.get("contract_sha256"),
        "precondition": hint.get("precondition"),
        "behavior_change": hint.get("behavior_change"),
        "source_episode_ids": list(hint.get("source_episode_ids") or []),
        "evidence_refs": list(hint.get("evidence_refs") or []),
        "gate_decision_sha256": hint.get("gate_decision_sha256"),
        "reasons": list(hint.get("reasons") or []),
    }


def retrieve_repair_memory_hints(
    snapshot: Mapping[str, Any],
    *,
    evidence: Mapping[str, bytes],
    query: Mapping[str, Any],
    skill_library: Mapping[str, Any] | None = None,
    skill_evidence: Mapping[str, bytes] | None = None,
    lifecycle: Mapping[str, Any] | None = None,
    skill_lifecycle: Mapping[str, Any] | None = None,
    now: str | None = None,
    expected_ledger_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_skill_provenance_sha256: str | None = None,
    max_episodes: int = 2,
    max_skills: int = 2,
    max_attention_points: int = 5,
    max_hint_chars: int = 5000,
    retrieval_cutoff: int | None = None,
) -> dict[str, Any]:
    """Canonical retrieval restricted to exact binary + same contract + same defect class."""
    if not isinstance(query, Mapping):
        raise BridgeError("invalid_query", "query must be an object")
    for field in ("case_id", "binary_sha256", "contract_sha256", "defect_class"):
        if field not in query:
            raise BridgeError("invalid_query", f"query missing {field}")
    scope_binary = _require_hex64(query["binary_sha256"], "query.binary_sha256", "invalid_query")
    scope_contract = _require_hex64(
        query["contract_sha256"], "query.contract_sha256", "invalid_query"
    )
    scope_defect = _require_slug(query["defect_class"], "query.defect_class", "invalid_query")
    lineage = verify_bridge_lineage(
        snapshot,
        skill_library=skill_library,
        evidence=evidence,
        skill_evidence=skill_evidence,
        expected_ledger_sha256=expected_ledger_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_skill_provenance_sha256=expected_skill_provenance_sha256,
    )
    effective_now = _now_utc() if now is None else _require_utc(now, "now", "invalid_timestamp")
    _ensure_active(snapshot, lifecycle, effective_now)
    if skill_library is not None:
        _ensure_active(skill_library, skill_lifecycle, effective_now)
    if skill_library is not None and skill_evidence is None:
        raise BridgeError("invalid_retrieval", "skill_evidence is required with skill_library")
    canonical_result = canonical.retrieve_memory_hints(
        snapshot,
        evidence=evidence,
        query=dict(query),
        skill_library=skill_library,
        skill_evidence=skill_evidence,
        lifecycle=lifecycle,
        skill_lifecycle=skill_lifecycle,
        now=effective_now,
        max_episodes=max_episodes,
        max_skills=max_skills,
        max_attention_points=max_attention_points,
        max_hint_chars=max_hint_chars,
        retrieval_cutoff=retrieval_cutoff,
    )
    all_hints = list(canonical_result.get("hints") or [])
    kept: list[dict[str, Any]] = []
    filtered_out: list[str] = []
    for hint in all_hints:
        if (
            hint.get("binary_sha256") == scope_binary
            and hint.get("contract_sha256") == scope_contract
            and hint.get("defect_class") == scope_defect
        ):
            kept.append(hint)
        else:
            filtered_out.append(str(hint.get("hint_id")))
    char_skipped: list[str] = []
    prompt_block = ""
    prompt_ids: list[str] = []
    while kept:
        block = {"kind": HINT_BLOCK_KIND, "schema_version": 1, "hints": kept}
        prompt_block = _canonical_json(block)
        if len(prompt_block) <= max_hint_chars:
            prompt_ids = [hint["hint_id"] for hint in kept]
            break
        dropped = kept.pop()
        char_skipped.append(str(dropped.get("hint_id")))
        prompt_block = ""
        prompt_ids = []
    proofs = _participation_proofs(snapshot, skill_library, kept, prompt_block)
    canonical_budget = dict(canonical_result.get("budget") or {})
    budget = {
        **canonical_budget,
        "attention_points_used": len(kept),
        "prompt_chars": len(prompt_block),
        "scope_filtered_out": len(filtered_out),
        "char_budget_skipped": len(char_skipped),
        "truncated": bool(canonical_budget.get("truncated") or filtered_out or char_skipped),
    }
    episode_ids = [hint["hint_id"] for hint in kept if hint.get("hint_type") == "episode"]
    skill_ids = [hint["hint_id"] for hint in kept if hint.get("hint_type") == "skill"]
    canonical_view = dict(canonical_result)
    canonical_view.update(
        {
            "hints": kept,
            "prompt_block": prompt_block,
            "prompt_hint_ids": prompt_ids,
            "episode_ids": episode_ids,
            "skill_ids": skill_ids,
            "query": dict(query),
            "claims": {
                **dict(canonical_result.get("claims") or {}),
                "memory_retrieved": bool(kept),
            },
        }
    )
    raw_block_kind = None
    try:
        raw_doc = json.loads(canonical_result.get("prompt_block") or "{}")
        if isinstance(raw_doc, dict) and isinstance(raw_doc.get("kind"), str):
            raw_block_kind = raw_doc["kind"]
    except (TypeError, ValueError):
        raw_block_kind = None
    snapshot_lifecycle = _active_lifecycle(
        snapshot, lifecycle, effective_now, canonical.SNAPSHOT_KIND
    )
    library_lifecycle = (
        _active_lifecycle(
            skill_library, skill_lifecycle, effective_now, canonical.SKILL_LIBRARY_KIND
        )
        if skill_library is not None
        else None
    )
    expires_at = snapshot.get("expires_at")
    skill_expires_at = skill_library.get("expires_at") if skill_library is not None else None
    lifecycle_metadata = {
        "expires_at": expires_at,
        "skill_expires_at": skill_expires_at,
        "lifecycle": snapshot_lifecycle,
        "skill_lifecycle": library_lifecycle,
        "revoked": False,
        "revoked_at": None,
        "revocation_reason": None,
    }
    export_bundle = {
        "schema_version": 1,
        "kind": "RepairMemoryHintsExportV1",
        "retrieval_kind": REPAIR_RETRIEVAL_KIND,
        "snapshot_sha256": snapshot["snapshot_sha256"],
        "skill_library_sha256": skill_library["library_sha256"] if skill_library else None,
        "ledger_sha256": lineage["ledger_sha256"],
        "ledger_revision": lineage["ledger_revision"],
        **lifecycle_metadata,
    }
    return {
        "kind": REPAIR_RETRIEVAL_KIND,
        "authority": AUTHORITY_MODULE,
        "snapshot_sha256": snapshot["snapshot_sha256"],
        "skill_library_sha256": skill_library["library_sha256"] if skill_library else None,
        "ledger_sha256": lineage["ledger_sha256"],
        "ledger_revision": lineage["ledger_revision"],
        "query": dict(query),
        "scope": {
            "binary_sha256": scope_binary,
            "contract_sha256": scope_contract,
            "defect_class": scope_defect,
            "exact_binary": True,
            "same_contract": True,
            "same_defect_class": True,
            "cross_binary_similarity_allowed": False,
        },
        "canonical_retrieval": canonical_view,
        "canonical_retrieval_raw": dict(canonical_result),
        "block_mapping": {
            "top_level_prompt_block_kind": HINT_BLOCK_KIND,
            "canonical_raw_prompt_block_kind": raw_block_kind,
            "canonical_retrieval_is_filtered_view": True,
            "top_level_hint_count": len(kept),
            "canonical_raw_hint_count": len(all_hints),
            "scope_filtered_out_ids": list(filtered_out),
            "char_budget_skipped_ids": list(char_skipped),
        },
        **lifecycle_metadata,
        "export_bundle": export_bundle,
        "hints": kept,
        "repair_hints": [_repair_hint(hint) for hint in kept],
        "prompt_block": prompt_block,
        "prompt_hint_ids": prompt_ids,
        "episode_ids": episode_ids,
        "skill_ids": skill_ids,
        "budget": budget,
        "scope_filtered_out_ids": filtered_out,
        "char_budget_skipped_ids": char_skipped,
        "participation_proofs": proofs,
        "claims": {
            **dict(canonical_result.get("claims") or {}),
            "memory_retrieved": bool(kept),
            "s3_complete": False,
            "v2_claim": False,
            "verified": False,
            "generalisation_claimed": False,
            "legacy_authority": False,
        },
        "limitations": [
            "Repair hints are training-memory suggestions only, not verdicts/expected "
            "outputs; exact binary/contract/defect scope enforced.",
            "Unused hints are never success; canonical participation/proof is recorded separately.",
        ],
    }


def export_repair_memory_hints_document(result: Mapping[str, Any]) -> dict[str, Any]:
    # Return a #502-compatible wrapper document for genuine #495 repair hints output.
    if not isinstance(result, Mapping) or result.get("kind") != REPAIR_RETRIEVAL_KIND:
        raise BridgeError("invalid_retrieval", "repair retrieval result required")
    wrapper: dict[str, Any] = {"retrieval": dict(result)}
    for field in (
        "expires_at",
        "skill_expires_at",
        "lifecycle",
        "skill_lifecycle",
        "revoked",
        "revoked_at",
        "revocation_reason",
    ):
        if field in result:
            wrapper[field] = result[field]
    return wrapper


def retrieve_repair_hints_from_store(
    store: canonical.ExperienceMemoryStore,
    snapshot_sha256: str,
    *,
    query: Mapping[str, Any],
    skill_library_sha256: str | None = None,
    now: str | None = None,
    expected_ledger_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_skill_provenance_sha256: str | None = None,
    max_episodes: int = 2,
    max_skills: int = 2,
    max_attention_points: int = 5,
    max_hint_chars: int = 5000,
    retrieval_cutoff: int | None = None,
) -> dict[str, Any]:
    """Retrieve repair hints from canonical store; stale/revoked/expired memory blocks."""
    if not isinstance(store, canonical.ExperienceMemoryStore):
        raise BridgeError("invalid_store", "store must be canonical ExperienceMemoryStore")
    effective_now = _now_utc() if now is None else _require_utc(now, "now", "invalid_timestamp")
    snapshot_status = store.memory_lifecycle_status(
        snapshot_sha256=snapshot_sha256, now=effective_now
    )
    if snapshot_status["status"] != "active":
        if snapshot_status["status"] == "expired":
            raise canonical.ExperienceMemoryError(
                "memory_expired",
                f"expired reasons={[item['reason_code'] for item in snapshot_status['reasons']]}",
            )
        raise canonical.ExperienceMemoryError(
            "memory_not_active",
            f"status={snapshot_status['status']} "
            f"reasons={[item['reason_code'] for item in snapshot_status['reasons']]}",
        )
    snapshot_bundle = store.load_snapshot_bundle(snapshot_sha256)
    library = None
    skill_evidence = None
    if skill_library_sha256 is not None:
        library_status = store.memory_lifecycle_status(
            library_sha256=skill_library_sha256, now=effective_now
        )
        if library_status["status"] != "active":
            if library_status["status"] == "expired":
                raise canonical.ExperienceMemoryError(
                    "memory_expired",
                    "skill library expired reasons="
                    f"{[item['reason_code'] for item in library_status['reasons']]}",
                )
            raise canonical.ExperienceMemoryError(
                "memory_not_active",
                f"skill library status={library_status['status']}",
            )
        library_bundle = store.load_skill_library_bundle(skill_library_sha256)
        library = library_bundle["library"]
        skill_evidence = library_bundle["evidence"]
    result = retrieve_repair_memory_hints(
        snapshot_bundle["snapshot"],
        evidence=snapshot_bundle["evidence"],
        query=query,
        skill_library=library,
        skill_evidence=skill_evidence,
        now=effective_now,
        expected_ledger_sha256=expected_ledger_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_skill_provenance_sha256=expected_skill_provenance_sha256,
        max_episodes=max_episodes,
        max_skills=max_skills,
        max_attention_points=max_attention_points,
        max_hint_chars=max_hint_chars,
        retrieval_cutoff=retrieval_cutoff,
    )
    return result


def record_repair_memory_participation(
    bridge_retrieval: Mapping[str, Any],
    *,
    target_kind: str,
    target_id: str,
    case_id: str,
    run_id: str,
    prompt_sha256: str,
    entered_prompt: bool | None = None,
    referenced: bool = False,
    affected_plan: bool = False,
    applied: bool = False,
    verified: bool = False,
    verification_proof: Mapping[str, Any] | None = None,
    verification_proof_bytes: bytes | None = None,
    created_at: str | None = None,
    participation_id: str | None = None,
    revoked_proof_sha256s: Sequence[str] = (),
) -> dict[str, Any]:
    """Record canonical participation/proof for a repair hint from bridge retrieval."""
    if (
        not isinstance(bridge_retrieval, Mapping)
        or bridge_retrieval.get("kind") != REPAIR_RETRIEVAL_KIND
    ):
        raise BridgeError("invalid_retrieval", "repair retrieval result required")
    prompt_ids = list(bridge_retrieval.get("prompt_hint_ids") or [])
    prompt_block = bridge_retrieval.get("prompt_block")
    if not isinstance(prompt_block, str) or not prompt_block.strip():
        raise BridgeError("invalid_retrieval", "non-empty prompt_block required")
    try:
        block_doc = json.loads(prompt_block)
    except (TypeError, ValueError) as exc:
        raise BridgeError("invalid_retrieval", "prompt_block is not valid JSON") from exc
    if (
        not isinstance(block_doc, dict)
        or block_doc.get("kind") != HINT_BLOCK_KIND
        or block_doc.get("schema_version") != 1
        or not isinstance(block_doc.get("hints"), list)
    ):
        raise BridgeError("invalid_retrieval", "prompt_block shape mismatch")
    block_ids = [hint.get("hint_id") for hint in block_doc["hints"] if isinstance(hint, dict)]
    if block_ids != prompt_ids:
        raise BridgeError("invalid_retrieval", "prompt_block hint ids mismatch prompt_hint_ids")
    if entered_prompt is None:
        entered = target_id in prompt_ids
    else:
        if not isinstance(entered_prompt, bool):
            raise BridgeError("invalid_participation", "entered_prompt must be boolean or None")
        entered = entered_prompt
    snapshot_sha = bridge_retrieval.get("snapshot_sha256")
    library_sha = bridge_retrieval.get("skill_library_sha256")
    retrieval_binding = {
        "snapshot_sha256": snapshot_sha,
        "skill_library_sha256": library_sha,
        "prompt_hint_ids": prompt_ids,
        "query": bridge_retrieval.get("query"),
        "prompt_block": bridge_retrieval.get("prompt_block", ""),
    }
    return canonical.record_participation(
        snapshot_sha256=snapshot_sha,
        target_kind=target_kind,
        target_id=target_id,
        case_id=case_id,
        run_id=run_id,
        prompt_sha256=prompt_sha256,
        entered_prompt=entered,
        referenced=referenced,
        affected_plan=affected_plan,
        applied=applied,
        verified=verified,
        verification_proof=verification_proof,
        verification_proof_bytes=verification_proof_bytes,
        skill_library_sha256=library_sha if target_kind == "skill" else None,
        created_at=created_at,
        participation_id=participation_id,
        retrieval=retrieval_binding,
        revoked_proof_sha256s=revoked_proof_sha256s,
    )
