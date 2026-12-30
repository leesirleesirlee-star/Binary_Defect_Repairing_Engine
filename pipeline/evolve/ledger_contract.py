"""Canonical evolve ledger/critic/scope contract validators and target projection (A9, F4 Option B).

Pure in-memory canonical dict validation and deterministic target projection. This
module is the contract foundation for later consumer migration; it does not import
unmerged branch modules, call providers/verifiers/guests, touch the filesystem, or
write gate ledgers. Full append-only gate ledger remains the sole authority; the
target projection is a derived read-only view.

Contracts:
- GateLedgerV1
- GateHistoryEntryV1 / AcceptedGateDecisionV1
- CriticRecordV1 / CriticSourceBindingV1
- GateScopeV1
- HiddenTruthScanPolicyV1
- TargetScopedGateProjectionV1
- RepairMemoryHintsV1

Hash functions are intentionally separate and non-interchangeable:
- critic_record_body_sha256: canonical body hash excluding record_id and raw output
  envelope keys (output/raw_verdict); equals #484 critic record_id for plain records
  and the envelope record_id for #497-style source-bound envelopes.
- critic_record_envelope_sha256: full critic envelope hash including record_id and
  raw output (equals #497 critic_record_sha256/source_critic_record_sha256).
- gate_proposal_sha256: canonical hash of a gate payload/proposal (entry proposal_sha256).
- gate_history_entry_sha256: canonical hash of an accepted history entry core
  excluding decision and critic_record keys (includes payload/gate/accepted_changes).
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any

SCHEMA_VERSION = 1
GATE_LEDGER_KIND = "GateLedgerV1"
GATE_HISTORY_ENTRY_KIND = "GateHistoryEntryV1"
ACCEPTED_GATE_DECISION_KIND = "AcceptedGateDecisionV1"
CRITIC_RECORD_KIND = "CriticRecordV1"
CRITIC_SOURCE_BINDING_KIND = "CriticSourceBindingV1"
GATE_SCOPE_KIND = "GateScopeV1"
TARGET_SCOPED_GATE_PROJECTION_KIND = "TargetScopedGateProjectionV1"
HIDDEN_TRUTH_SCAN_POLICY_KIND = "HiddenTruthScanPolicyV1"
REPAIR_MEMORY_HINTS_KIND = "RepairMemoryHintsV1"
REPAIR_MEMORY_HINT_BLOCK_KIND = "RepairMemoryHintBlockV1"
TARGET_FILTER_POLICY_VERSION = "target_exact_scope_v1"
UNSCOPED_HISTORY_REASON = "unscoped_history"
CRITIC_AUTHORITY = "critic_advisory_not_verifier"
GATE_ONLY_AUTHORITY = "gate_decision_record_not_critic"
GATE_ONLY_MODE = "gate_only"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


class CanonicalContractError(ValueError):
    """Fail-closed canonical contract error with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _fail(code: str, detail: str = "") -> None:
    raise CanonicalContractError(code, detail)


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise CanonicalContractError("not_canonical_json", str(exc)) from exc


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


def _require_sha256(value: Any, label: str, code: str = "invalid_hash") -> str:
    if not _is_sha256(value):
        _fail(code, f"{label} must be 64 lowercase hex")
    return value


def _require_str(value: Any, label: str, code: str = "invalid_field") -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(code, f"{label} must be a non-empty string")
    return value


def _require_id(value: Any, label: str, code: str = "invalid_id") -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        _fail(code, f"{label} invalid identifier")
    return value


def _require_int(value: Any, label: str, *, minimum: int = 0, code: str = "invalid_int") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        _fail(code, f"{label} must be an integer >= {minimum}")
    return value


def _require_bool(value: Any, label: str, code: str = "invalid_bool") -> bool:
    if type(value) is not bool:
        _fail(code, f"{label} must be boolean")
    return value


def _require_dict(value: Any, label: str, code: str = "invalid_type") -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(code, f"{label} must be an object")
    return value


def _require_list(value: Any, label: str, code: str = "invalid_type") -> list[Any]:
    if not isinstance(value, list):
        _fail(code, f"{label} must be a list")
    return value


def _deep_copy(value: Any) -> Any:
    return copy.deepcopy(value)


def _rate(value: Any, label: str) -> float | int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail("invalid_rate", f"{label} must be a number or null")
    return value


# ---------------------------------------------------------------------------
# Hash domains (separated, non-interchangeable)
# ---------------------------------------------------------------------------


def _critic_body_view(record: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in record.items()
        if key not in ("record_id", "output", "raw_verdict")
    }


def critic_record_body_sha256(record: Mapping[str, Any]) -> str:
    """Body hash excluding record_id and raw output envelope fields."""
    _require_dict(record, "critic record", "invalid_critic_record")
    return _sha256_json(_critic_body_view(record))


def critic_record_envelope_sha256(record: Mapping[str, Any]) -> str:
    """Full critic envelope hash including record_id and raw output."""
    _require_dict(record, "critic record", "invalid_critic_record")
    return _sha256_json(record)


def gate_proposal_sha256(proposal: Mapping[str, Any]) -> str:
    """Canonical gate payload/proposal hash."""
    _require_dict(proposal, "gate proposal", "invalid_gate_proposal")
    return _sha256_json(proposal)


def gate_history_entry_sha256(entry: Mapping[str, Any]) -> str:
    """Accepted history entry core hash excluding decision and critic_record."""
    _require_dict(entry, "gate history entry", "invalid_history_entry")
    core = {key: value for key, value in entry.items() if key not in ("decision", "critic_record")}
    return _sha256_json(core)


def target_scope_sha256(target: Mapping[str, Any]) -> str:
    return _sha256_json(_validate_scope(target, "target"))


# ---------------------------------------------------------------------------
# Shared hidden-truth tokenizer / policy (F1)
# ---------------------------------------------------------------------------

HIDDEN_TRUTH_SCAN_POLICY_V1: dict[str, Any] = {
    "schema_version": 1,
    "kind": HIDDEN_TRUTH_SCAN_POLICY_KIND,
    "policy_version": "HiddenTruthScanPolicyV1",
    "derived_tokens": [
        "truth",
        "hidden",
        "expected",
        "golden",
        "gold",
        "oracle",
        "answer",
        "sealed",
        "holdout",
        "training_data",
        "label",
    ],
    "opaque_tokens": [
        "truth",
        "hidden",
        "expected",
        "golden",
        "gold",
        "oracle",
        "answer",
        "sealed",
        "holdout",
        "training_data",
    ],
    "allowlisted_keys": {
        "derived": ["reason", "reasons"],
        "opaque": ["reason", "reasons", "label", "labels"],
    },
    "explicit_false_flags": ["hidden_truth_included", "sealed_visible"],
    "case_id_map_fields": ["participation", "attribution"],
    "normalization": ["NFKC", "casefold", "separator_to_underscore", "strip_zero_width"],
}


def validate_hidden_truth_scan_policy(policy: Any) -> dict[str, Any]:
    doc = _require_dict(policy, "hidden truth policy", "invalid_hidden_truth_policy")
    required = {
        "schema_version",
        "kind",
        "policy_version",
        "derived_tokens",
        "opaque_tokens",
        "allowlisted_keys",
        "explicit_false_flags",
        "case_id_map_fields",
        "normalization",
    }
    if set(doc) != required:
        _fail("invalid_hidden_truth_policy", "policy keys mismatch")
    if doc["schema_version"] != 1 or doc["kind"] != HIDDEN_TRUTH_SCAN_POLICY_KIND:
        _fail("invalid_hidden_truth_policy", "policy kind/schema mismatch")
    if doc["policy_version"] != HIDDEN_TRUTH_SCAN_POLICY_KIND:
        _fail("invalid_hidden_truth_policy", "policy_version mismatch")
    for key in (
        "derived_tokens",
        "opaque_tokens",
        "explicit_false_flags",
        "case_id_map_fields",
        "normalization",
    ):
        value = doc[key]
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            _fail("invalid_hidden_truth_policy", f"{key} must be a list of strings")
    allowed = doc["allowlisted_keys"]
    if not isinstance(allowed, dict) or set(allowed) != {"derived", "opaque"}:
        _fail("invalid_hidden_truth_policy", "allowlisted_keys must have derived/opaque")
    for mode in ("derived", "opaque"):
        value = allowed[mode]
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            _fail("invalid_hidden_truth_policy", f"allowlisted_keys.{mode} invalid")
    return _deep_copy(doc)


_CONFUSABLE_TRANSLATION = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0456": "i",
        "\u0455": "s",
        "\u0501": "d",
        "\u04bb": "h",
        "\u03b1": "a",
        "\u03b5": "e",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03c5": "u",
        "\u03b9": "i",
        "\u03ba": "k",
        "\u03c7": "x",
    }
)


def _decode_escapes(key: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        return chr(int(match.group(1), 16))

    decoded = re.sub(r"\\u([0-9a-fA-F]{4})", _replace, key)
    decoded = re.sub(r"\\x([0-9a-fA-F]{2})", _replace, decoded)
    return decoded


def _normalize_key(key: str) -> str:
    decoded = _decode_escapes(key)
    normalized = (
        unicodedata.normalize("NFKC", decoded).translate(_CONFUSABLE_TRANSLATION).casefold()
    )
    normalized = "".join(ch for ch in normalized if unicodedata.category(ch) not in ("Cf", "Cc"))
    return re.sub(r"[^a-z0-9]+", "_", normalized).strip("_")


def scan_hidden_truth(
    value: Any,
    *,
    mode: str = "derived",
    policy: Mapping[str, Any] | None = None,
    path: str = "$",
) -> Any:
    """Fail closed on hidden-truth keys/flags using the shared policy.

    mode derived: memory-copied/active-skill/provenance fields; label is a token.
    mode opaque: raw gate/payload/decision/critic maps; label/reason allowed but
    truth/hidden/expected/golden/answer/sealed/holdout/training_data still fail.
    mode case_map: dynamic case-id map keys are audit data; only values/flags are
    scanned (participation/attribution case-id maps).
    """
    if mode not in ("derived", "opaque", "case_map"):
        _fail("invalid_hidden_truth_policy", "scan mode invalid")
    doc = (
        HIDDEN_TRUTH_SCAN_POLICY_V1 if policy is None else validate_hidden_truth_scan_policy(policy)
    )
    tokens = doc["derived_tokens"] if mode == "derived" else doc["opaque_tokens"]
    allow = set(doc["allowlisted_keys"]["derived" if mode == "derived" else "opaque"])
    flags = set(doc["explicit_false_flags"])
    return _scan_hidden_child(value, mode=mode, tokens=tokens, allow=allow, flags=flags, path=path)


def _scan_hidden_child(
    value: Any,
    *,
    mode: str,
    tokens: Iterable[str],
    allow: set[str],
    flags: set[str],
    path: str,
) -> Any:
    if isinstance(value, dict):
        for raw_key, child in value.items():
            if not isinstance(raw_key, str):
                _fail("hidden_truth_forbidden", f"{path} has non-string key")
            normalized = _normalize_key(raw_key)
            child_path = f"{path}.{raw_key}"
            if normalized in flags:
                if child is not False:
                    _fail("hidden_truth_forbidden", child_path)
                continue
            if mode != "case_map" and normalized not in allow:
                if any(token in normalized for token in tokens):
                    _fail("hidden_truth_forbidden", child_path)
            if isinstance(child, (dict, list)):
                child_mode = "opaque" if mode == "case_map" else mode
                _scan_hidden_child(
                    child,
                    mode=child_mode,
                    tokens=tokens,
                    allow=allow,
                    flags=flags,
                    path=child_path,
                )
        return value
    if isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _scan_hidden_child(
                child,
                mode=mode,
                tokens=tokens,
                allow=allow,
                flags=flags,
                path=f"{path}[{index}]",
            )
    return value


# ---------------------------------------------------------------------------
# GateScopeV1
# ---------------------------------------------------------------------------

_SCOPE_KEYS = frozenset({"binary_sha256", "contract_sha256", "defect_class"})


def _validate_scope(scope: Any, label: str = "scope") -> dict[str, str]:
    doc = _require_dict(scope, label, "invalid_scope")
    if set(doc) != _SCOPE_KEYS:
        _fail(
            "invalid_scope",
            f"{label} keys must be exactly binary_sha256, contract_sha256, defect_class",
        )
    binary = _require_sha256(doc["binary_sha256"], f"{label}.binary_sha256", "invalid_scope")
    contract = _require_sha256(doc["contract_sha256"], f"{label}.contract_sha256", "invalid_scope")
    defect = _require_str(doc["defect_class"], f"{label}.defect_class", "invalid_scope")
    return {"binary_sha256": binary, "contract_sha256": contract, "defect_class": defect}


def validate_gate_scope(scope: Any) -> dict[str, str]:
    return _validate_scope(scope, "GateScopeV1")


# ---------------------------------------------------------------------------
# CriticRecordV1 / CriticSourceBindingV1
# ---------------------------------------------------------------------------

_CRITIC_BODY_KEYS = (
    "schema_version",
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
)
_CRITIC_BODY_KEYSET = frozenset(_CRITIC_BODY_KEYS)
_CRITIC_OUTPUT_KEYS = frozenset({"output", "raw_verdict"})
_CRITIC_SOURCE_ALLOWED_FIELDS = (
    "source_proposal_id",
    "source_proposal_sha256",
    "source_critic_record_id",
    "source_critic_record_sha256",
    "source_fit_evidence_sha256",
    "source_output_sha256",
    "source_judge_id",
    "source_judge_version",
    "source_prompt_sha256",
)
_CRITIC_SOURCE_BINDING_BASE_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        *_CRITIC_SOURCE_ALLOWED_FIELDS,
        "critic_record_body_sha256",
        "critic_record_envelope_sha256",
        "gate_proposal_sha256",
    }
)
_CRITIC_ENVELOPE_EXTRA_KEYS = frozenset(
    {
        "source_critic_record",
        "critic_source_binding",
        "hidden_truth_included",
        "critic_record_body_sha256",
        "critic_record_envelope_sha256",
        "gate_proposal_sha256",
    }
)


def _critic_output(record: Mapping[str, Any]) -> dict[str, Any] | None:
    has_output = "output" in record
    has_alias = "raw_verdict" in record
    if has_output and has_alias:
        if record["output"] != record["raw_verdict"]:
            _fail("critic_output_conflict", "output and raw_verdict differ")
    if has_output:
        output = record["output"]
    elif has_alias:
        output = record["raw_verdict"]
    else:
        return None
    if not isinstance(output, dict):
        _fail("critic_raw_output_invalid", "raw critic output must be an object")
    return _deep_copy(output)


def _critic_output_sha(record: Mapping[str, Any]) -> str | None:
    output = _critic_output(record)
    if output is None:
        return None
    return _sha256_json(output)


def _validate_critic_core(
    record: Any,
    *,
    require_approved: bool,
    allow_gate_only: bool = False,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    doc = _require_dict(record, "critic record", "invalid_critic_record")
    # Canonical body view: all fields except record_id/output/raw_verdict
    # (includes hidden_truth_included and allowed envelope extras consistently).
    body = _critic_body_view(doc)
    missing = sorted(_CRITIC_BODY_KEYSET - set(body))
    if missing:
        _fail("invalid_critic_record", "missing body keys: " + ", ".join(missing))
    allowed = (
        _CRITIC_BODY_KEYSET
        | {"record_id"}
        | _CRITIC_OUTPUT_KEYS
        | _CRITIC_ENVELOPE_EXTRA_KEYS
        | set(_CRITIC_SOURCE_ALLOWED_FIELDS)
    )
    unknown = sorted(set(doc) - allowed)
    if unknown:
        _fail("invalid_critic_record", "unknown keys: " + ", ".join(unknown))
    if body["schema_version"] != 1 or isinstance(body["schema_version"], bool):
        _fail("invalid_critic_record", "schema_version must be 1")
    if body["proposal_id"] is not None:
        _require_str(body["proposal_id"], "critic.proposal_id", "invalid_critic_record")
    for field in (
        "proposal_sha256",
        "prompt_sha256",
        "fit_evidence_sha256",
        "input_sha256",
        "output_sha256",
    ):
        _require_sha256(body[field], f"critic.{field}", "invalid_critic_record")
    _require_str(body["judge_id"], "critic.judge_id", "invalid_critic_record")
    _require_str(body["judge_version"], "critic.judge_version", "invalid_critic_record")
    _require_str(body["mode"], "critic.mode", "invalid_critic_record")
    _require_bool(body["judge_called"], "critic.judge_called", "invalid_critic_record")
    _require_bool(body["sealed_visible"], "critic.sealed_visible", "invalid_critic_record")
    if body["sealed_visible"] is not False:
        _fail("hidden_truth_forbidden", "critic.sealed_visible must be false")
    _require_str(body["authority"], "critic.authority", "invalid_critic_record")
    visible = _require_list(
        body["visible_inputs"], "critic.visible_inputs", "invalid_critic_record"
    )
    if not all(isinstance(item, str) and item for item in visible):
        _fail("invalid_critic_record", "critic.visible_inputs must be non-empty strings")
    verdict = _require_dict(body["verdict"], "critic.verdict", "invalid_critic_record")
    if not isinstance(verdict.get("ok"), bool):
        _fail("invalid_critic_record", "critic.verdict.ok must be boolean")
    _require_str(verdict.get("reason"), "critic.verdict.reason", "invalid_critic_record")
    _require_str(verdict.get("stage"), "critic.verdict.stage", "invalid_critic_record")
    if "hidden_truth_included" in doc:
        if doc["hidden_truth_included"] is not False:
            _fail("hidden_truth_forbidden", "critic.hidden_truth_included must be false")
    _require_sha256(doc.get("record_id"), "critic.record_id", "invalid_critic_record")
    output = _critic_output(doc)
    if output is not None:
        output_sha = _sha256_json(output)
        if body["output_sha256"] != output_sha:
            _fail("critic_output_sha256_mismatch", "critic output_sha256 does not bind raw output")
    if require_approved:
        if body["authority"] != CRITIC_AUTHORITY:
            _fail(
                "critic_not_production",
                "approved critic authority must be critic_advisory_not_verifier",
            )
        if body["mode"] != "production":
            _fail("critic_not_production", "approved critic mode must be production")
        if body["judge_called"] is not True:
            _fail("critic_not_called", "approved critic requires judge_called=true")
        if output is None:
            _fail("critic_output_required", "approved critic requires raw output object")
        if verdict.get("ok") is not True or verdict.get("stage") != "judge":
            _fail("critic_not_approved", "approved critic requires verdict ok=true stage=judge")
        if any(marker in body["judge_id"].lower() for marker in ("offline", "permissive", "demo")):
            _fail("critic_not_production", "demo/offline judge is not approved critic evidence")
    elif not allow_gate_only:
        if body["authority"] == GATE_ONLY_AUTHORITY or body["mode"] == GATE_ONLY_MODE:
            _fail("critic_gate_only", "gate-only provenance is not a critic record")
    return body, output


def _source_body_validate(source: Any) -> dict[str, Any]:
    doc = _require_dict(source, "source critic record", "invalid_critic_record")
    unknown = sorted(
        set(doc)
        - (_CRITIC_BODY_KEYSET | {"record_id"} | _CRITIC_OUTPUT_KEYS | {"hidden_truth_included"})
    )
    if unknown:
        _fail(
            "invalid_critic_record",
            "source critic record has unknown/source fields: " + ", ".join(unknown),
        )
    body, output = _validate_critic_core(doc, require_approved=True)
    record_id = _require_sha256(
        doc.get("record_id"), "source critic record_id", "invalid_critic_record"
    )
    if record_id != critic_record_body_sha256(doc):
        _fail(
            "critic_record_body_sha256_mismatch", "source critic record_id does not match body hash"
        )
    if doc.get("output_sha256") != _sha256_json(output):
        _fail("critic_output_sha256_mismatch", "source critic output_sha256 mismatch")
    return doc


def _build_critic_source_binding(
    source_critic_record: Mapping[str, Any],
    *,
    gate_proposal_sha256: str,
    gate_history_entry_sha256: str | None = None,
    raw_output: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    source = _source_body_validate(source_critic_record)
    source_record_id = source["record_id"]
    if source_record_id != critic_record_body_sha256(source):
        _fail("critic_record_body_sha256_mismatch", "source critic body hash mismatch")
    output = _critic_output(source)
    if output is None:
        _fail("critic_output_required", "source critic raw output is required")
    if raw_output is not None:
        if not isinstance(raw_output, dict):
            _fail("critic_raw_output_invalid", "raw_output must be an object")
        if _sha256_json(raw_output) != _sha256_json(output):
            _fail("critic_output_sha256_mismatch", "explicit raw output differs from source")
    gate_sha = _require_sha256(gate_proposal_sha256, "gate_proposal_sha256")
    source_envelope_sha = _sha256_json(source)
    binding: dict[str, Any] = {
        "schema_version": 1,
        "kind": CRITIC_SOURCE_BINDING_KIND,
        "source_proposal_id": _require_str(source["proposal_id"], "source.proposal_id"),
        "source_proposal_sha256": source["proposal_sha256"],
        "source_critic_record_id": source_record_id,
        "source_critic_record_sha256": source_envelope_sha,
        "source_fit_evidence_sha256": source["fit_evidence_sha256"],
        "source_output_sha256": source["output_sha256"],
        "source_judge_id": source["judge_id"],
        "source_judge_version": source["judge_version"],
        "source_prompt_sha256": source["prompt_sha256"],
        "critic_record_body_sha256": source_record_id,
        "critic_record_envelope_sha256": source_envelope_sha,
        "gate_proposal_sha256": gate_sha,
    }
    if gate_history_entry_sha256 is not None:
        binding["gate_history_entry_sha256"] = _require_sha256(
            gate_history_entry_sha256, "gate_history_entry_sha256"
        )
    return binding


def validate_critic_source_binding(
    critic_record: Any,
    *,
    entry_proposal_sha256: str | None = None,
    entry_core_sha256: str | None = None,
    require_approved: bool = True,
) -> dict[str, Any]:
    """Validate a CriticSourceBindingV1 envelope and source critic record."""
    doc = _require_dict(critic_record, "critic envelope", "invalid_critic_record")
    unknown_source = sorted(
        key
        for key in doc
        if key.startswith("source_")
        and key not in {*_CRITIC_SOURCE_ALLOWED_FIELDS, "source_critic_record"}
    )
    if unknown_source:
        _fail("critic_source_unknown_fields", ",".join(unknown_source))
    missing_source = sorted(
        field
        for field in (*_CRITIC_SOURCE_ALLOWED_FIELDS, "source_critic_record")
        if field not in doc
    )
    if missing_source:
        _fail("critic_source_missing_fields", ",".join(missing_source))
    nested = doc.get("source_critic_record")
    if not isinstance(nested, dict):
        _fail("critic_source_record_not_an_object", "source_critic_record must be object")
    gate_sha = _require_sha256(doc.get("proposal_sha256"), "envelope.proposal_sha256")
    if entry_proposal_sha256 is not None and gate_sha != _require_sha256(
        entry_proposal_sha256, "entry_proposal_sha256"
    ):
        _fail(
            "critic_source_gate_proposal_sha256_mismatch",
            "envelope proposal_sha256 != entry proposal_sha256",
        )
    binding = doc.get("critic_source_binding")
    if not isinstance(binding, dict):
        _fail("critic_source_binding_required", "critic_source_binding object required")
    allowed_keys = set(_CRITIC_SOURCE_BINDING_BASE_KEYS) | {"gate_history_entry_sha256"}
    unknown_binding = sorted(set(binding) - allowed_keys)
    if unknown_binding:
        _fail("critic_source_binding_unknown_fields", ",".join(unknown_binding))
    missing_binding = sorted(_CRITIC_SOURCE_BINDING_BASE_KEYS - set(binding))
    if missing_binding:
        _fail("critic_source_binding_missing_fields", ",".join(missing_binding))
    history_sha = binding.get("gate_history_entry_sha256")
    if not _is_sha256(history_sha):
        _fail("critic_source_binding_missing_fields", "gate_history_entry_sha256 required")
    output = _critic_output(doc)
    if output is None:
        _fail("critic_output_required", "envelope raw output required")
    expected = _build_critic_source_binding(
        nested,
        gate_proposal_sha256=gate_sha,
        gate_history_entry_sha256=history_sha,
        raw_output=output,
    )
    if binding != expected:
        _fail(
            "critic_source_binding_mismatch", "critic_source_binding does not match source/envelope"
        )
    if entry_core_sha256 is not None and history_sha != _require_sha256(
        entry_core_sha256, "entry_core_sha256"
    ):
        _fail(
            "critic_source_gate_history_entry_sha256_mismatch", "gate_history_entry_sha256 mismatch"
        )
    for field in _CRITIC_SOURCE_ALLOWED_FIELDS:
        if doc.get(field) != binding[field]:
            _fail("critic_source_field_mismatch", field)
    # Envelope body hash binds all envelope fields except record_id/output/raw_verdict.
    envelope_body = {
        key: value
        for key, value in doc.items()
        if key not in ("record_id", "output", "raw_verdict")
    }
    if doc.get("record_id") != _sha256_json(envelope_body):
        _fail(
            "critic_record_envelope_sha256_mismatch",
            "envelope record_id does not match envelope body",
        )
    if doc.get("output_sha256") != _sha256_json(output):
        _fail("critic_output_sha256_mismatch", "envelope output_sha256 mismatch")
    if doc.get("output_sha256") != expected["source_output_sha256"]:
        _fail("critic_record_output_sha256_not_source", "envelope output_sha256 != source")
    nested_output = _critic_output(nested)
    if nested_output is not None and output != nested_output:
        _fail("critic_record_output_mismatch_source", "envelope output differs from source")
    for envelope_field, expected_field in (
        ("judge_id", "source_judge_id"),
        ("judge_version", "source_judge_version"),
        ("prompt_sha256", "source_prompt_sha256"),
        ("fit_evidence_sha256", "source_fit_evidence_sha256"),
    ):
        if doc.get(envelope_field) != expected[expected_field]:
            _fail("critic_source_field_mismatch", envelope_field)
    if require_approved:
        _validate_critic_core(doc, require_approved=True)
    return _deep_copy(binding)


def validate_critic_record(
    record: Any,
    *,
    require_approved: bool = False,
    allow_gate_only: bool = False,
) -> dict[str, Any]:
    """Validate CriticRecordV1 (plain #484 body or #497 source-bound envelope)."""
    doc = _require_dict(record, "critic record", "invalid_critic_record")
    has_source = any(
        key in doc
        for key in ("critic_source_binding", "source_critic_record", *_CRITIC_SOURCE_ALLOWED_FIELDS)
    )
    # Shared hidden-truth scan: envelope/body derived keys strict; raw output opaque.
    output = _critic_output(doc) if ("output" in doc or "raw_verdict" in doc) else None
    scan_view = {
        key: value
        for key, value in doc.items()
        if key not in ("output", "raw_verdict", "source_critic_record")
    }
    scan_hidden_truth(scan_view, mode="derived")
    if output is not None:
        scan_hidden_truth(output, mode="opaque", path="$.output")
    if has_source:
        validate_critic_source_binding(doc, require_approved=require_approved)
        _validate_critic_core(doc, require_approved=require_approved, allow_gate_only=False)
        return _deep_copy(doc)
    body, output = _validate_critic_core(
        doc, require_approved=require_approved, allow_gate_only=allow_gate_only
    )
    if doc.get("record_id") != critic_record_body_sha256(doc):
        # Legacy rejection records (no raw output, no hidden_truth_included flag)
        # in pre-canonical #484/#495 vectors may retain a non-recomputable
        # historical record_id. Approved records, records with raw output, and
        # any record with explicit hidden_truth_included must bind the canonical
        # body hash (including hidden_truth_included); old excluding-flag IDs are
        # rejected, never auto-converted.
        if require_approved or output is not None or "hidden_truth_included" in doc:
            _fail("critic_record_body_sha256_mismatch", "record_id does not match critic body hash")
    if output is not None and body["output_sha256"] != _sha256_json(output):
        _fail("critic_output_sha256_mismatch", "output_sha256 does not match raw output")
    return _deep_copy(doc)


# ---------------------------------------------------------------------------
# GateHistoryEntryV1 / AcceptedGateDecisionV1 / GateLedgerV1
# ---------------------------------------------------------------------------

_ACCEPTED_ENTRY_REQUIRED = frozenset(
    {
        "revision",
        "heldout_id",
        "accepted",
        "baseline_rate",
        "candidate_rate",
        "proposal_sha256",
        "gate",
        "reasons",
        "accepted_changes",
        "payload",
        "critic_record",
        "decision",
    }
)
_ACCEPTED_ENTRY_OPTIONAL = frozenset(
    {
        "gate_rate",
        "measurement_rate",
        "goodhart",
        "cost",
        "cost_budget",
        "cost_measured",
        "skill_costs",
        "costs_unmeasured",
        "participation",
        "retired",
        "attribution",
    }
)
_REJECTION_ENTRY_ALLOWED = frozenset(
    {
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
)
_GATE_ENTRY_REJECTED_ALLOWED = frozenset(
    {
        "revision",
        "heldout_id",
        "accepted",
        "baseline_rate",
        "candidate_rate",
        "proposal_sha256",
        "gate",
        "reasons",
        "payload",
        "decision",
        "critic_record",
        "retired",
        "attribution",
        "participation",
    }
)
_DECISION_ALLOWED = frozenset(
    {
        "stage",
        "accepted",
        "reason",
        "reasons",
        "payload",
        "payload_sha256",
        "critic_record",
        "critic_record_id",
        "critic_record_sha256",
        "source_proposal_sha256",
        "gate",
        "retired",
        "accepted_changes",
        "merged_stats",
        "evidence",
        "critic_source_binding",
        "hash_domains",
        "revision",
    }
)
_DECISION_EVIDENCE_ALLOWED = frozenset(
    {
        "gate_accepted",
        "gate_sha256",
        "payload_sha256",
        "proposal_sha256",
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "critic_record_sha256",
        "verifier_evidence",
        "source_proposal_id",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_judge_id",
        "source_judge_version",
        "source_prompt_sha256",
        "source_binding",
        "hash_domains",
    }
)
_DECISION_EVIDENCE_SOURCE_SHA_FIELDS = (
    "source_proposal_sha256",
    "source_critic_record_id",
    "source_critic_record_sha256",
    "source_fit_evidence_sha256",
    "source_output_sha256",
    "source_prompt_sha256",
)
_SKILL_ALLOWED = frozenset(
    {
        "id",
        "defect_class",
        "precondition",
        "behavior_change",
        "status",
        "added_revision",
        "retired_revision",
        "binary_sha256",
        "contract_sha256",
        "source_ids",
        "evidence",
        "behavior_change_variants",
        "failure_signature",
        "signature_sha256",
        "support",
        "cost",
        "cost_measured",
    }
)


def _validate_skill_row(
    skill: Any,
    *,
    label: str,
    require_active_scope: bool,
    allow_legacy_unscoped: bool = False,
    mode: str = "derived",
) -> dict[str, Any]:
    row = _require_dict(skill, label, "invalid_skill")
    scan_hidden_truth(row, mode=mode, path=label)
    unknown = sorted(set(row) - _SKILL_ALLOWED)
    if unknown:
        _fail("invalid_skill", f"{label} has unknown keys: " + ", ".join(unknown))
    _require_id(row.get("id"), f"{label}.id", "invalid_skill")
    _require_str(row.get("defect_class"), f"{label}.defect_class", "invalid_skill")
    _require_str(row.get("precondition"), f"{label}.precondition", "invalid_skill")
    _require_str(row.get("behavior_change"), f"{label}.behavior_change", "invalid_skill")
    if require_active_scope:
        has_binary = "binary_sha256" in row
        has_contract = "contract_sha256" in row
        if has_binary != has_contract:
            _fail(
                "legacy_unscoped_skill",
                f"{label} requires both recorded binary_sha256/contract_sha256 "
                "(partial scope rejected)",
            )
        if not has_binary and not has_contract:
            if not allow_legacy_unscoped:
                _fail(
                    "legacy_unscoped_skill",
                    f"{label} requires recorded binary_sha256/contract_sha256",
                )
            # M1 F4: historical unscoped records stay in canonical history for
            # read-only display/audit; never assigned a scope or backfilled here.
        else:
            _validate_scope(
                {
                    "binary_sha256": row["binary_sha256"],
                    "contract_sha256": row["contract_sha256"],
                    "defect_class": row["defect_class"],
                },
                label,
            )
    else:
        if "binary_sha256" in row or "contract_sha256" in row:
            _validate_scope(
                {
                    "binary_sha256": row.get("binary_sha256"),
                    "contract_sha256": row.get("contract_sha256"),
                    "defect_class": row["defect_class"],
                },
                label,
            )
    for list_field in ("source_ids", "evidence", "behavior_change_variants"):
        if list_field in row:
            value = _require_list(row[list_field], f"{label}.{list_field}", "invalid_skill")
            if not all(isinstance(item, str) and item for item in value):
                _fail("invalid_skill", f"{label}.{list_field} must be non-empty strings")
    if "failure_signature" in row:
        _require_str(row["failure_signature"], f"{label}.failure_signature", "invalid_skill")
    if "signature_sha256" in row:
        _require_sha256(row["signature_sha256"], f"{label}.signature_sha256", "invalid_skill")
    if "support" in row:
        _require_int(row["support"], f"{label}.support", minimum=1, code="invalid_skill")
    if require_active_scope:
        if row.get("status") != "active":
            _fail("invalid_skill", f"{label}.status must be active")
        _require_int(
            row.get("added_revision"), f"{label}.added_revision", minimum=1, code="invalid_skill"
        )
    else:
        if row.get("status") not in ("retired", "revoked"):
            _fail("invalid_skill", f"{label}.status must be retired or revoked")
    return _deep_copy(row)


def _critic_original_source_proposal_sha(critic: Mapping[str, Any]) -> str:
    binding = critic.get("critic_source_binding")
    if isinstance(binding, dict) and "source_proposal_sha256" in binding:
        return binding["source_proposal_sha256"]
    return critic["proposal_sha256"]


def validate_gate_history_entry(
    entry: Any,
    *,
    index: int | None = None,
    ledger_revision: int | None = None,
    require_accepted: bool = False,
) -> dict[str, Any]:
    """Validate GateHistoryEntryV1 (accepted gate, rejected gate, or record_rejection)."""
    label = f"history[{index}]" if index is not None else "history entry"
    doc = _require_dict(entry, label, "invalid_history_entry")
    scan_hidden_truth(
        {
            key: value
            for key, value in doc.items()
            if key
            not in ("gate", "payload", "decision", "critic_record", "participation", "attribution")
        },
        mode="derived",
        path=label,
    )
    for key in ("gate", "payload", "decision", "critic_record"):
        if key in doc:
            scan_hidden_truth(doc[key], mode="opaque", path=f"{label}.{key}")
    for key in ("participation", "attribution"):
        if key in doc:
            scan_hidden_truth(doc[key], mode="case_map", path=f"{label}.{key}")
    revision = _require_int(
        doc.get("revision"), f"{label}.revision", minimum=1, code="invalid_history_entry"
    )
    if ledger_revision is not None and revision > ledger_revision:
        _fail("invalid_history_entry", f"{label}.revision exceeds ledger revision")
    accepted = doc.get("accepted")
    if type(accepted) is not bool:
        _fail("invalid_history_entry", f"{label}.accepted must be boolean")
    if require_accepted and accepted is not True:
        _fail("gate_only_or_rejected", f"{label} is not an accepted gate entry")
    has_gate = "gate" in doc
    if accepted:
        if not has_gate:
            _fail("missing_decision_or_gate", f"{label} accepted entry requires gate object")
        _validate_accepted_gate_entry(doc, label, revision)
        return _deep_copy(doc)
    if has_gate:
        _validate_rejected_gate_entry(doc, label, revision)
        return _deep_copy(doc)
    _validate_record_rejection_entry(doc, label, revision)
    return _deep_copy(doc)


def _validate_gate_obj(gate: Any, label: str, *, expected_accepted: bool) -> dict[str, Any]:
    g = _require_dict(gate, f"{label}.gate", "invalid_history_entry")
    if type(g.get("accepted")) is not bool or g.get("accepted") is not expected_accepted:
        _fail("gate_accepted_mismatch", f"{label}.gate.accepted mismatch")
    for rate_key in ("baseline_rate", "candidate_rate"):
        if rate_key not in g:
            _fail("invalid_history_entry", f"{label}.gate.{rate_key} required")
        _rate(g[rate_key], f"{label}.gate.{rate_key}")
    if expected_accepted:
        reasons = _require_list(g.get("reasons"), f"{label}.gate.reasons", "invalid_history_entry")
        if not all(isinstance(reason, str) for reason in reasons):
            _fail("invalid_history_entry", f"{label}.gate.reasons must be strings")
    return g


def _validate_rates_and_common(doc: Mapping[str, Any], label: str, gate: Mapping[str, Any]) -> None:
    for rate_key in ("baseline_rate", "candidate_rate"):
        if rate_key not in doc:
            _fail("invalid_history_entry", f"{label}.{rate_key} required")
        entry_rate = _rate(doc[rate_key], f"{label}.{rate_key}")
        gate_rate = _rate(gate[rate_key], f"{label}.gate.{rate_key}")
        if entry_rate != gate_rate:
            _fail("gate_rate_mismatch", f"{label}.{rate_key} != gate.{rate_key}")


def _validate_decision_evidence(
    decision: Mapping[str, Any],
    critic: Mapping[str, Any],
    label: str,
    *,
    entry_proposal_sha256: str,
    entry_payload_sha256: str,
    entry_gate_sha256: str,
) -> None:
    """Reject unknown/hidden evidence fields and bind all known evidence hashes."""
    if "evidence" not in decision:
        return
    evidence = _require_dict(decision["evidence"], f"{label}.decision.evidence", "invalid_decision")
    unknown = sorted(set(evidence) - _DECISION_EVIDENCE_ALLOWED)
    if unknown:
        _fail(
            "unknown_evidence_field",
            f"{label}.decision.evidence has unexpected keys: " + ", ".join(unknown),
        )
    if "gate_accepted" in evidence:
        if type(evidence["gate_accepted"]) is not bool:
            _fail("invalid_decision_evidence", "evidence.gate_accepted must be boolean")
        if evidence["gate_accepted"] is not True:
            _fail(
                "decision_evidence_mismatch",
                f"{label}.decision.evidence.gate_accepted does not match accepted gate",
            )
    expected_hashes = {
        "gate_sha256": entry_gate_sha256,
        "payload_sha256": entry_payload_sha256,
        "proposal_sha256": entry_proposal_sha256,
        "critic_record_sha256": critic_record_envelope_sha256(critic),
    }
    for field, expected_value in expected_hashes.items():
        if field in evidence:
            actual = _require_sha256(
                evidence[field], f"{label}.decision.evidence.{field}", "invalid_decision_evidence"
            )
            if actual != expected_value:
                _fail(
                    "decision_evidence_mismatch",
                    f"{label}.decision.evidence.{field} does not match accepted entry/gate/critic",
                )
    for field in _DECISION_EVIDENCE_SOURCE_SHA_FIELDS:
        if field in evidence:
            _require_sha256(
                evidence[field], f"{label}.decision.evidence.{field}", "invalid_decision_evidence"
            )
    for field in ("source_proposal_id", "source_judge_id", "source_judge_version"):
        if field in evidence:
            _require_str(
                evidence[field], f"{label}.decision.evidence.{field}", "invalid_decision_evidence"
            )
    if "verifier_evidence" in evidence:
        _require_dict(
            evidence["verifier_evidence"],
            f"{label}.decision.evidence.verifier_evidence",
            "invalid_decision_evidence",
        )
    if "hash_domains" in evidence:
        _require_dict(
            evidence["hash_domains"],
            f"{label}.decision.evidence.hash_domains",
            "invalid_decision_evidence",
        )
    if "source_binding" in evidence:
        _require_dict(
            evidence["source_binding"],
            f"{label}.decision.evidence.source_binding",
            "invalid_decision_evidence",
        )
    binding = critic.get("critic_source_binding")
    source_evidence_fields = set(_CRITIC_SOURCE_ALLOWED_FIELDS) | {"source_binding", "hash_domains"}
    if not isinstance(binding, dict):
        unbound = sorted(field for field in source_evidence_fields if field in evidence)
        if unbound:
            _fail(
                "decision_evidence_source_binding_required",
                f"{label}.decision.evidence requires critic_source_binding for: "
                + ", ".join(unbound),
            )
    if isinstance(binding, dict):
        for field in _CRITIC_SOURCE_ALLOWED_FIELDS:
            if field in evidence and evidence[field] != binding[field]:
                _fail(
                    "decision_evidence_mismatch",
                    f"{label}.decision.evidence.{field} does not match critic_source_binding",
                )
        if "source_binding" in evidence and evidence["source_binding"] != binding:
            _fail(
                "decision_evidence_mismatch", f"{label}.decision.evidence.source_binding mismatch"
            )
        expected_domains = {
            "critic_record_body_sha256": binding["critic_record_body_sha256"],
            "critic_record_envelope_sha256": binding["critic_record_envelope_sha256"],
            "gate_proposal_sha256": binding["gate_proposal_sha256"],
            "gate_history_entry_sha256": binding["gate_history_entry_sha256"],
        }
        if "hash_domains" in evidence and evidence["hash_domains"] != expected_domains:
            _fail("decision_evidence_mismatch", f"{label}.decision.evidence.hash_domains mismatch")


def _validate_accepted_gate_entry(doc: dict[str, Any], label: str, revision: int) -> None:
    allowed = _ACCEPTED_ENTRY_REQUIRED | _ACCEPTED_ENTRY_OPTIONAL
    unknown = sorted(set(doc) - allowed)
    if unknown:
        _fail("invalid_history_entry", f"{label} has unexpected keys: " + ", ".join(unknown))
    missing = sorted(_ACCEPTED_ENTRY_REQUIRED - set(doc))
    if missing:
        _fail("missing_decision_or_payload", f"{label} missing keys: " + ", ".join(missing))
    gate = _validate_gate_obj(doc["gate"], label, expected_accepted=True)
    _validate_rates_and_common(doc, label, gate)
    _require_str(doc.get("heldout_id"), f"{label}.heldout_id", "invalid_history_entry")
    reasons = _require_list(doc.get("reasons"), f"{label}.reasons", "invalid_history_entry")
    if not all(isinstance(reason, str) for reason in reasons):
        _fail("invalid_history_entry", f"{label}.reasons must be strings")
    proposal_sha = _require_sha256(
        doc.get("proposal_sha256"), f"{label}.proposal_sha256", "invalid_history_entry"
    )
    payload = _require_dict(doc.get("payload"), f"{label}.payload", "invalid_history_entry")
    if gate_proposal_sha256(payload) != proposal_sha:
        _fail("proposal_sha256_mismatch", f"{label}.proposal_sha256 does not bind payload")
    accepted_changes = _require_dict(
        doc.get("accepted_changes"), f"{label}.accepted_changes", "invalid_history_entry"
    )
    hypotheses = _require_list(
        accepted_changes.get("hypotheses"),
        f"{label}.accepted_changes.hypotheses",
        "invalid_history_entry",
    )
    if not hypotheses or not all(isinstance(item, str) and item for item in hypotheses):
        _fail("invalid_history_entry", "accepted_changes.hypotheses must be non-empty strings")
    if len(set(hypotheses)) != len(hypotheses):
        _fail("invalid_history_entry", "accepted_changes.hypotheses duplicate")
    payload_hypotheses = _require_list(
        payload.get("hypotheses"), f"{label}.payload.hypotheses", "invalid_history_entry"
    )
    if not all(isinstance(item, dict) for item in payload_hypotheses):
        _fail("invalid_history_entry", "payload.hypotheses must be objects")
    if [item.get("id") for item in payload_hypotheses] != hypotheses:
        _fail(
            "accepted_changes_mismatch",
            "accepted_changes.hypotheses do not match payload hypotheses",
        )
    if "routes" in accepted_changes:
        _require_list(
            accepted_changes["routes"], f"{label}.accepted_changes.routes", "invalid_history_entry"
        )

    critic = _require_dict(
        doc.get("critic_record"), f"{label}.critic_record", "invalid_history_entry"
    )
    validate_critic_record(critic, require_approved=True)
    critic_proposal_sha = critic["proposal_sha256"]
    if critic_proposal_sha != proposal_sha:
        # Direct #484 merged-loop shape: critic binds original proposal, entry
        # proposal_sha256 binds merged gate payload; source fields/env are not used.
        if any(key in critic for key in ("critic_source_binding", "source_critic_record")):
            _fail(
                "source_proposal_mismatch",
                f"{label} envelope critic proposal_sha256 must bind gate payload",
            )
    if critic_proposal_sha == proposal_sha and any(
        key in critic for key in ("critic_source_binding", "source_critic_record")
    ):
        validate_critic_source_binding(
            critic,
            entry_proposal_sha256=proposal_sha,
            entry_core_sha256=gate_history_entry_sha256(doc),
        )

    decision = _require_dict(doc.get("decision"), f"{label}.decision", "missing_decision")
    unknown_decision = sorted(set(decision) - _DECISION_ALLOWED)
    if unknown_decision:
        _fail(
            "invalid_decision",
            f"{label}.decision has unexpected keys: " + ", ".join(unknown_decision),
        )
    if decision.get("stage") != "gate":
        _fail("missing_decision_stage", f"{label}.decision.stage must be gate")
    if "accepted" in decision and decision["accepted"] is not True:
        _fail(
            "decision_accepted_mismatch",
            f"{label}.decision.accepted must be true for accepted entry",
        )
    if "payload" not in decision or decision["payload"] != payload:
        _fail("decision_payload_mismatch", f"{label}.decision.payload must match entry payload")
    if "payload_sha256" in decision and decision["payload_sha256"] != proposal_sha:
        _fail("decision_payload_sha256_mismatch", f"{label}.decision.payload_sha256 mismatch")
    if "critic_record" not in decision or decision["critic_record"] != critic:
        _fail(
            "decision_critic_mismatch",
            f"{label}.decision.critic_record must match entry critic_record",
        )
    if "critic_record_id" in decision and decision["critic_record_id"] != critic["record_id"]:
        _fail("decision_critic_record_id_mismatch", f"{label}.decision.critic_record_id mismatch")
    if "critic_record_sha256" in decision and decision[
        "critic_record_sha256"
    ] != critic_record_envelope_sha256(critic):
        _fail(
            "decision_critic_record_sha256_mismatch",
            f"{label}.decision.critic_record_sha256 mismatch",
        )
    expected_source_proposal = critic_proposal_sha
    if (
        "source_proposal_sha256" not in decision
        or decision["source_proposal_sha256"] != expected_source_proposal
    ):
        _fail(
            "decision_source_proposal_mismatch",
            f"{label}.decision.source_proposal_sha256 must bind critic_record.proposal_sha256",
        )
    if "gate" in decision and decision["gate"] != doc["gate"]:
        _fail("decision_gate_mismatch", f"{label}.decision.gate mismatch")
    if "accepted_changes" in decision and decision["accepted_changes"] != accepted_changes:
        _fail("decision_accepted_changes_mismatch", f"{label}.decision.accepted_changes mismatch")
    if "retired" in decision and decision["retired"] != doc.get("retired", []):
        _fail("decision_retired_mismatch", f"{label}.decision.retired mismatch")
    if "revision" in decision and decision["revision"] != revision:
        _fail("decision_revision_mismatch", f"{label}.decision.revision mismatch")
    if "critic_source_binding" in decision:
        binding = critic.get("critic_source_binding")
        if not isinstance(binding, dict) or decision["critic_source_binding"] != binding:
            _fail(
                "decision_critic_source_binding_mismatch",
                f"{label}.decision.critic_source_binding mismatch",
            )
    if "hash_domains" in decision:
        binding = critic.get("critic_source_binding")
        if not isinstance(binding, dict):
            _fail("decision_hash_domains_invalid", "hash_domains require source binding")
        expected_domains = {
            "critic_record_body_sha256": binding["critic_record_body_sha256"],
            "critic_record_envelope_sha256": binding["critic_record_envelope_sha256"],
            "gate_proposal_sha256": binding["gate_proposal_sha256"],
            "gate_history_entry_sha256": binding["gate_history_entry_sha256"],
        }
        if decision["hash_domains"] != expected_domains:
            _fail("decision_hash_domains_mismatch", "decision.hash_domains mismatch")
    if "merged_stats" in decision:
        _require_dict(
            decision["merged_stats"], f"{label}.decision.merged_stats", "invalid_decision"
        )
    _validate_decision_evidence(
        decision,
        critic,
        label,
        entry_proposal_sha256=proposal_sha,
        entry_payload_sha256=_sha256_json(payload),
        entry_gate_sha256=_sha256_json(gate),
    )


def _validate_rejected_gate_entry(doc: dict[str, Any], label: str, revision: int) -> None:
    allowed = _GATE_ENTRY_REJECTED_ALLOWED
    unknown = sorted(set(doc) - allowed)
    if unknown:
        _fail(
            "invalid_history_entry",
            f"{label} rejected gate has unexpected keys: " + ", ".join(unknown),
        )
    gate = _validate_gate_obj(doc["gate"], label, expected_accepted=False)
    _validate_rates_and_common(doc, label, gate)
    _require_str(doc.get("heldout_id"), f"{label}.heldout_id", "invalid_history_entry")
    reasons = _require_list(doc.get("reasons"), f"{label}.reasons", "invalid_history_entry")
    if not all(isinstance(reason, str) for reason in reasons):
        _fail("invalid_history_entry", f"{label}.reasons must be strings")
    if "accepted_changes" in doc:
        _fail("invalid_history_entry", f"{label} rejected gate must not have accepted_changes")
    if "payload" in doc:
        payload = _require_dict(doc["payload"], f"{label}.payload", "invalid_history_entry")
        _require_sha256(
            doc.get("proposal_sha256"), f"{label}.proposal_sha256", "invalid_history_entry"
        )
        if gate_proposal_sha256(payload) != doc["proposal_sha256"]:
            _fail("proposal_sha256_mismatch", f"{label}.proposal_sha256 does not bind payload")
    else:
        _require_sha256(
            doc.get("proposal_sha256"), f"{label}.proposal_sha256", "invalid_history_entry"
        )
    if "critic_record" in doc:
        validate_critic_record(doc["critic_record"], require_approved=False)
    if "decision" in doc:
        decision = _require_dict(doc["decision"], f"{label}.decision", "invalid_history_entry")
        if "payload" in decision and "payload" in doc and decision["payload"] != doc["payload"]:
            _fail("decision_payload_mismatch", f"{label}.decision.payload mismatch")
        if (
            "critic_record" in decision
            and "critic_record" in doc
            and decision["critic_record"] != doc["critic_record"]
        ):
            _fail("decision_critic_mismatch", f"{label}.decision.critic_record mismatch")


def _validate_record_rejection_entry(doc: dict[str, Any], label: str, revision: int) -> None:
    unknown = sorted(set(doc) - _REJECTION_ENTRY_ALLOWED)
    if unknown:
        _fail(
            "invalid_history_entry",
            f"{label} record_rejection has disallowed keys: " + ", ".join(unknown),
        )
    if "stage" not in doc:
        _fail("invalid_history_entry", f"{label}.stage required for record_rejection")
    _require_str(doc.get("stage"), f"{label}.stage", "invalid_history_entry")
    if "payload" not in doc:
        _fail("invalid_history_entry", f"{label}.payload required for record_rejection")
    payload = _require_dict(doc["payload"], f"{label}.payload", "invalid_history_entry")
    proposal_sha = _require_sha256(
        doc.get("proposal_sha256"), f"{label}.proposal_sha256", "invalid_history_entry"
    )
    if gate_proposal_sha256(payload) != proposal_sha:
        _fail("proposal_sha256_mismatch", f"{label}.proposal_sha256 does not bind payload")
    _require_str(doc.get("heldout_id"), f"{label}.heldout_id", "invalid_history_entry")
    if doc.get("baseline_rate") is not None or doc.get("candidate_rate") is not None:
        _fail("invalid_history_entry", f"{label} rejection rates must be null")
    reasons = _require_list(doc.get("reasons"), f"{label}.reasons", "invalid_history_entry")
    if not reasons or not all(isinstance(reason, str) and reason for reason in reasons):
        _fail("invalid_history_entry", f"{label} rejection reasons must be non-empty strings")
    if "critic_record" in doc:
        validate_critic_record(doc["critic_record"], require_approved=False)


_LEDGER_TOP_ALLOWED = frozenset(
    {
        "schema_version",
        "ledger_id",
        "revision",
        "active_skills",
        "retired_skills",
        "history",
        "routes",
        "participation",
        "status",
        "revoked",
        "revoked_at",
        "revoked_skills",
        "created_at",
        "updated_at",
    }
)


def validate_gate_ledger(ledger: Any) -> dict[str, Any]:
    """Validate GateLedgerV1 (full append-only ledger remains authority)."""
    doc = _require_dict(ledger, "gate ledger", "invalid_gate_ledger")
    unknown = sorted(set(doc) - _LEDGER_TOP_ALLOWED)
    if unknown:
        _fail("invalid_gate_ledger", "ledger has unexpected keys: " + ", ".join(unknown))
    scan_hidden_truth(
        {
            key: value
            for key, value in doc.items()
            if key
            not in ("active_skills", "retired_skills", "revoked_skills", "history", "participation")
        },
        mode="derived",
        path="ledger",
    )
    if "participation" in doc:
        scan_hidden_truth(doc["participation"], mode="case_map", path="ledger.participation")
    if doc.get("schema_version") != 1 or isinstance(doc.get("schema_version"), bool):
        _fail("invalid_gate_ledger", "schema_version must be 1")
    _require_str(doc.get("ledger_id"), "ledger.ledger_id", "invalid_gate_ledger")
    revision = _require_int(
        doc.get("revision"), "ledger.revision", minimum=0, code="invalid_gate_ledger"
    )
    if doc.get("revoked") is True or doc.get("revoked_at") is not None:
        _fail("ledger_revoked", "revoked ledger cannot be approved/projected")
    if "status" in doc and doc["status"] not in ("active", "approved"):
        _fail("invalid_gate_ledger", "ledger status is not approved/active")
    active = _require_list(doc.get("active_skills"), "ledger.active_skills", "invalid_gate_ledger")
    retired = _require_list(
        doc.get("retired_skills"), "ledger.retired_skills", "invalid_gate_ledger"
    )
    history = _require_list(doc.get("history"), "ledger.history", "invalid_gate_ledger")
    if "routes" in doc:
        _require_list(doc["routes"], "ledger.routes", "invalid_gate_ledger")
    if "revoked_skills" in doc:
        revoked_rows = _require_list(
            doc["revoked_skills"], "ledger.revoked_skills", "invalid_gate_ledger"
        )
        for idx, row in enumerate(revoked_rows):
            scan_hidden_truth(row, mode="derived", path=f"ledger.revoked_skills[{idx}]")
    validated_history: list[dict[str, Any]] = []
    history_revisions: list[int] = []
    accepted_revisions: dict[int, set[str]] = {}
    for index, entry in enumerate(history):
        checked = validate_gate_history_entry(entry, index=index, ledger_revision=revision)
        entry_revision = checked["revision"]
        history_revisions.append(entry_revision)
        if checked["accepted"]:
            hypotheses = set(checked["accepted_changes"]["hypotheses"])
            accepted_revisions[entry_revision] = hypotheses
        validated_history.append(checked)
    if history_revisions != sorted(history_revisions) or len(set(history_revisions)) != len(
        history_revisions
    ):
        _fail("invalid_gate_ledger", "history revisions must be unique and ascending")
    if history_revisions != list(range(1, revision + 1)):
        _fail("invalid_gate_ledger", "history revisions must be contiguous 1..ledger revision")
    active_ids: set[str] = set()
    validated_active: list[dict[str, Any]] = []
    for idx, skill in enumerate(active):
        row = _validate_skill_row(
            skill,
            label=f"ledger.active_skills[{idx}]",
            require_active_scope=True,
            allow_legacy_unscoped=True,
        )
        if row["id"] in active_ids:
            _fail("invalid_gate_ledger", f"duplicate active skill {row['id']}")
        active_ids.add(row["id"])
        approved_ids = accepted_revisions.get(row["added_revision"], set())
        if row["id"] not in approved_ids:
            _fail(
                "unapproved_active_skill",
                f"active skill {row['id']} is not approved by its added_revision gate",
            )
        validated_active.append(row)
    retired_ids: set[str] = set()
    for idx, skill in enumerate(retired):
        row = _validate_skill_row(
            skill, label=f"ledger.retired_skills[{idx}]", require_active_scope=False
        )
        if row["id"] in retired_ids:
            _fail("invalid_gate_ledger", f"duplicate retired skill {row['id']}")
        if row["id"] in active_ids:
            _fail("invalid_gate_ledger", f"skill {row['id']} cannot be both active and retired")
        retired_ids.add(row["id"])
    if "revoked_skills" in doc:
        for idx, row in enumerate(doc["revoked_skills"]):
            _require_dict(row, f"ledger.revoked_skills[{idx}]", "invalid_gate_ledger")
            _require_id(row.get("id"), f"ledger.revoked_skills[{idx}].id", "invalid_gate_ledger")
    result = _deep_copy(doc)
    result["history"] = validated_history
    result["active_skills"] = validated_active
    return result


# ---------------------------------------------------------------------------
# F4 Option B: deterministic target-scoped projection; full ledger stays authority
# ---------------------------------------------------------------------------

_PROJECTION_ALLOWED_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "authority",
        "ledger_id",
        "ledger_revision",
        "ledger_sha256",
        "gate_revision",
        "target",
        "target_sha256",
        "filter_policy",
        "filter_policy_version",
        "selected_skill_ids",
        "selected_skill_ids_sha256",
        "selected_skills",
        "audit",
        "omission_audit_sha256",
        "snapshot_binding",
        "claims",
        "projection_sha256",
    }
)

_FILTER_FIELDS = (
    ("binary_sha256", "binary_sha256_mismatch"),
    ("contract_sha256", "contract_sha256_mismatch"),
    ("defect_class", "defect_class_mismatch"),
)


def _is_legacy_unscoped_skill(row: Mapping[str, Any]) -> bool:
    """Historical unscoped records have neither recorded scope field (no backfill)."""
    return "binary_sha256" not in row and "contract_sha256" not in row


def _projection_body(projection: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in projection.items() if key != "projection_sha256"}


def _projection_sha256(projection: Mapping[str, Any]) -> str:
    return _sha256_json(_projection_body(projection))


def _selected_ids_sha256(ids: Iterable[str]) -> str:
    return _sha256_json(sorted(ids))


def project_gate_ledger_for_target(
    ledger: Any,
    *,
    target: Any = None,
    binary_sha256: str | None = None,
    contract_sha256: str | None = None,
    defect_class: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_ledger_sha256: str | None = None,
) -> dict[str, Any]:
    """Project the full validated ledger to one exact target scope (F4 Option B).

    Full append-only ledger remains authority. Selection requires exact
    binary_sha256 + contract_sha256 + defect_class; non-selected active skills are
    emitted only as audit metadata (id/scope/defect/filter_reason), never as
    injectable content. Historical unscoped records remain valid in the full
    ledger (never backfilled) and are never selected; if present, active or
    retired unscoped history is listed in the omission audit with
    filter_reason unscoped_history. The projection binds full ledger SHA/revision,
    selected IDs SHA, filter policy version and target SHA; consumers must treat
    it as stale when ledger revision/SHA changes.
    """
    validated = validate_gate_ledger(ledger)
    ledger_revision = validated["revision"]
    ledger_sha = _sha256_json(validated)
    if expected_ledger_revision is not None:
        if (
            isinstance(expected_ledger_revision, bool)
            or not isinstance(expected_ledger_revision, int)
            or expected_ledger_revision < 0
        ):
            _fail("invalid_expected_revision", "expected_ledger_revision invalid")
        if ledger_revision != expected_ledger_revision:
            _fail(
                "stale_ledger_revision",
                f"ledger revision {ledger_revision} != expected {expected_ledger_revision}",
            )
    if expected_ledger_sha256 is not None:
        expected_ledger_sha256 = _require_sha256(expected_ledger_sha256, "expected_ledger_sha256")
        if ledger_sha != expected_ledger_sha256:
            _fail("stale_ledger_sha256", "ledger SHA-256 differs from expected")
    if target is not None:
        if binary_sha256 is not None or contract_sha256 is not None or defect_class is not None:
            _fail("invalid_target", "supply target object or target fields, not both")
        scope = _validate_scope(target, "target")
    else:
        scope = _validate_scope(
            {
                "binary_sha256": binary_sha256,
                "contract_sha256": contract_sha256,
                "defect_class": defect_class,
            },
            "target",
        )
    selected: list[dict[str, Any]] = []
    non_selected: list[dict[str, Any]] = []
    for row in validated["active_skills"]:
        if _is_legacy_unscoped_skill(row):
            # M1 F4: never selected, never backfilled; omission audit says so.
            non_selected.append(
                {
                    "skill_id": row["id"],
                    "defect_class": row["defect_class"],
                    "filter_reason": UNSCOPED_HISTORY_REASON,
                }
            )
            continue
        reasons = [reason for field, reason in _FILTER_FIELDS if row.get(field) != scope[field]]
        if not reasons:
            selected.append(_deep_copy(row))
        else:
            non_selected.append(
                {
                    "skill_id": row["id"],
                    "binary_sha256": row["binary_sha256"],
                    "contract_sha256": row["contract_sha256"],
                    "defect_class": row["defect_class"],
                    "filter_reason": "+".join(reasons),
                }
            )
    # Historical unscoped retired records are also audited (never selectable).
    for row in validated.get("retired_skills", []):
        if _is_legacy_unscoped_skill(row):
            non_selected.append(
                {
                    "skill_id": row["id"],
                    "defect_class": row["defect_class"],
                    "filter_reason": UNSCOPED_HISTORY_REASON,
                }
            )
    selected.sort(key=lambda item: item["id"])
    non_selected.sort(key=lambda item: item["skill_id"])
    selected_ids = [item["id"] for item in selected]
    selected_ids_sha = _selected_ids_sha256(selected_ids)
    target_sha = target_scope_sha256(scope)
    gate_revisions = [
        entry["revision"] for entry in validated["history"] if entry["accepted"] and "gate" in entry
    ]
    audit = {
        "selected_count": len(selected),
        "non_selected_count": len(non_selected),
        "non_selected_skills": non_selected,
    }
    omission_audit_sha = _sha256_json(audit)
    body: dict[str, Any] = {
        "schema_version": 1,
        "kind": TARGET_SCOPED_GATE_PROJECTION_KIND,
        "authority": "full_gate_ledger",
        "ledger_id": validated["ledger_id"],
        "ledger_revision": ledger_revision,
        "ledger_sha256": ledger_sha,
        "gate_revision": max(gate_revisions) if gate_revisions else None,
        "target": scope,
        "target_sha256": target_sha,
        "filter_policy": {
            "version": TARGET_FILTER_POLICY_VERSION,
            "match_fields": ["binary_sha256", "contract_sha256", "defect_class"],
            "unscoped": "reject",
            "deterministic": True,
        },
        "filter_policy_version": TARGET_FILTER_POLICY_VERSION,
        "selected_skill_ids": selected_ids,
        "selected_skill_ids_sha256": selected_ids_sha,
        "selected_skills": selected,
        "audit": audit,
        "omission_audit_sha256": omission_audit_sha,
        "snapshot_binding": {
            "ledger_sha256": ledger_sha,
            "ledger_revision": ledger_revision,
            "selected_skill_ids_sha256": selected_ids_sha,
            "omission_audit_sha256": omission_audit_sha,
            "filter_policy_version": TARGET_FILTER_POLICY_VERSION,
            "target_sha256": target_sha,
        },
        "claims": {
            "projection_is_not_authority": True,
            "full_ledger_is_authority": True,
            "selected_skills_are_active_gate_approved": True,
            "global_acceptance_claimed": False,
            "verified": False,
        },
    }
    body["projection_sha256"] = _sha256_json(body)
    return _deep_copy(body)


def validate_target_scoped_gate_projection(
    projection: Any,
    *,
    ledger: Any = None,
    expected_ledger_revision: int | None = None,
    expected_ledger_sha256: str | None = None,
    expected_projection_sha256: str | None = None,
    expected_selected_skill_ids_sha256: str | None = None,
    expected_omission_audit_sha256: str | None = None,
) -> dict[str, Any]:
    """Validate TargetScopedGateProjectionV1 and detect staleness/tamper.

    Without the full ledger, a caller must supply the trusted full projection
    digest (expected_projection_sha256) from an authenticated manifest. That
    digest covers selected_skills content, target, ledger metadata, filter
    policy and omission audit. Expected selected-IDs and omission-audit digests
    alone are NOT a trusted anchor (they do not cover injectable selected-skill
    content or ledger metadata); expected ledger hashes/revisions alone are not
    sufficient either. With ledger=, the projection is recomputed and compared.
    """
    doc = _require_dict(projection, "target projection", "invalid_projection")
    if doc.get("kind") != TARGET_SCOPED_GATE_PROJECTION_KIND or doc.get("schema_version") != 1:
        _fail("invalid_projection", "kind/schema_version mismatch")
    # M1 F4/A9: projections also reject hidden/sealed truth leakage (before
    # schema unknown-key cleanup so hidden keys keep hidden_truth_forbidden).
    scan_hidden_truth(doc, mode="derived", path="projection")
    unknown_projection = sorted(set(doc) - _PROJECTION_ALLOWED_KEYS)
    if unknown_projection:
        _fail(
            "invalid_projection",
            "projection has unexpected keys: " + ", ".join(unknown_projection),
        )
    if doc.get("authority") != "full_gate_ledger":
        _fail("invalid_projection", "authority must be full_gate_ledger")
    claimed = _require_sha256(
        doc.get("projection_sha256"), "projection.projection_sha256", "invalid_projection"
    )
    if claimed != _projection_sha256(doc):
        _fail("projection_sha256_mismatch", "projection SHA-256 mismatch")
    scope = _validate_scope(doc.get("target"), "projection.target")
    target_sha = _require_sha256(
        doc.get("target_sha256"), "projection.target_sha256", "invalid_projection"
    )
    if target_sha != target_scope_sha256(scope):
        _fail("projection_target_sha256_mismatch", "target SHA mismatch")
    if doc.get("filter_policy_version") != TARGET_FILTER_POLICY_VERSION:
        _fail("invalid_projection", "filter policy version mismatch")
    if doc.get("filter_policy") != {
        "version": TARGET_FILTER_POLICY_VERSION,
        "match_fields": ["binary_sha256", "contract_sha256", "defect_class"],
        "unscoped": "reject",
        "deterministic": True,
    }:
        _fail("invalid_projection", "filter policy mismatch")
    ledger_revision = _require_int(
        doc.get("ledger_revision"),
        "projection.ledger_revision",
        minimum=0,
        code="invalid_projection",
    )
    ledger_sha = _require_sha256(
        doc.get("ledger_sha256"), "projection.ledger_sha256", "invalid_projection"
    )
    selected = _require_list(
        doc.get("selected_skills"), "projection.selected_skills", "invalid_projection"
    )
    selected_ids = _require_list(
        doc.get("selected_skill_ids"), "projection.selected_skill_ids", "invalid_projection"
    )
    if not all(isinstance(item, str) for item in selected_ids) or selected_ids != sorted(
        selected_ids
    ):
        _fail("invalid_projection", "selected_skill_ids must be sorted strings")
    computed_ids = []
    for idx, row in enumerate(selected):
        checked = _validate_skill_row(
            row, label=f"projection.selected_skills[{idx}]", require_active_scope=True
        )
        if (
            checked["binary_sha256"] != scope["binary_sha256"]
            or checked["contract_sha256"] != scope["contract_sha256"]
            or checked["defect_class"] != scope["defect_class"]
        ):
            _fail("projection_scope_violation", "selected skill does not exactly match target")
        computed_ids.append(checked["id"])
    if sorted(computed_ids) != selected_ids:
        _fail("invalid_projection", "selected_skill_ids != selected_skills ids")
    ids_sha = _require_sha256(
        doc.get("selected_skill_ids_sha256"),
        "projection.selected_skill_ids_sha256",
        "invalid_projection",
    )
    if ids_sha != _selected_ids_sha256(selected_ids):
        _fail("projection_selected_ids_sha256_mismatch", "selected ids SHA mismatch")
    audit = _require_dict(doc.get("audit"), "projection.audit", "invalid_projection")
    if audit.get("selected_count") != len(selected) or audit.get("non_selected_count") != len(
        _require_list(
            audit.get("non_selected_skills"),
            "projection.audit.non_selected_skills",
            "invalid_projection",
        )
    ):
        _fail("invalid_projection", "audit counts mismatch")
    audit_ids: set[str] = set()
    for idx, row in enumerate(audit["non_selected_skills"]):
        item = _require_dict(row, f"audit.non_selected_skills[{idx}]", "invalid_projection")
        keys = set(item)
        if keys == {
            "skill_id",
            "binary_sha256",
            "contract_sha256",
            "defect_class",
            "filter_reason",
        }:
            _validate_scope(
                {
                    "binary_sha256": item["binary_sha256"],
                    "contract_sha256": item["contract_sha256"],
                    "defect_class": item["defect_class"],
                },
                f"audit.non_selected_skills[{idx}]",
            )
            reason = _require_str(
                item["filter_reason"], "audit.filter_reason", "invalid_projection"
            )
            if reason == UNSCOPED_HISTORY_REASON:
                _fail(
                    "invalid_projection",
                    "unscoped_history audit row must not carry scope fields (no backfill)",
                )
        elif keys == {"skill_id", "defect_class", "filter_reason"}:
            _require_str(item["defect_class"], "audit.defect_class", "invalid_projection")
            reason = _require_str(
                item["filter_reason"], "audit.filter_reason", "invalid_projection"
            )
            if reason != UNSCOPED_HISTORY_REASON:
                _fail(
                    "invalid_projection",
                    "unscoped audit row filter_reason must be unscoped_history",
                )
        else:
            _fail("invalid_projection", "non-selected audit row keys invalid")
        skill_id = _require_id(item["skill_id"], "audit.skill_id", "invalid_projection")
        if skill_id in selected_ids:
            _fail("invalid_projection", "audit non-selected overlaps selected ids")
        if skill_id in audit_ids:
            _fail("invalid_projection", "audit non-selected duplicate skill ids")
        audit_ids.add(skill_id)
    omission_audit_sha = _require_sha256(
        doc.get("omission_audit_sha256"),
        "projection.omission_audit_sha256",
        "invalid_projection",
    )
    if omission_audit_sha != _sha256_json(audit):
        _fail("projection_omission_audit_sha256_mismatch", "omission audit SHA mismatch")
    binding = _require_dict(
        doc.get("snapshot_binding"), "projection.snapshot_binding", "invalid_projection"
    )
    expected_binding = {
        "ledger_sha256": ledger_sha,
        "ledger_revision": ledger_revision,
        "selected_skill_ids_sha256": ids_sha,
        "omission_audit_sha256": omission_audit_sha,
        "filter_policy_version": TARGET_FILTER_POLICY_VERSION,
        "target_sha256": target_sha,
    }
    if binding != expected_binding:
        _fail("projection_binding_mismatch", "snapshot_binding mismatch")
    if expected_ledger_revision is not None and ledger_revision != expected_ledger_revision:
        _fail(
            "stale_ledger_revision",
            f"projection ledger revision {ledger_revision} != expected {expected_ledger_revision}",
        )
    if expected_ledger_sha256 is not None and ledger_sha != _require_sha256(
        expected_ledger_sha256, "expected_ledger_sha256"
    ):
        _fail("stale_ledger_sha256", "projection ledger SHA differs from expected")
    trusted_anchor = False
    if expected_projection_sha256 is not None:
        if claimed != _require_sha256(expected_projection_sha256, "expected_projection_sha256"):
            _fail(
                "projection_sha256_mismatch",
                "projection SHA does not match trusted expected digest",
            )
        trusted_anchor = True
    if expected_selected_skill_ids_sha256 is not None:
        if ids_sha != _require_sha256(
            expected_selected_skill_ids_sha256, "expected_selected_skill_ids_sha256"
        ):
            _fail(
                "projection_selected_ids_sha256_mismatch",
                "selected IDs SHA does not match trusted expected digest",
            )
    if expected_omission_audit_sha256 is not None:
        if omission_audit_sha != _require_sha256(
            expected_omission_audit_sha256, "expected_omission_audit_sha256"
        ):
            _fail(
                "projection_omission_audit_sha256_mismatch",
                "omission audit SHA does not match trusted expected digest",
            )
    # Dual selected-IDs + omission-audit digests do NOT cover selected_skills
    # content, target, filter policy or ledger metadata; only the full projection
    # digest (expected_projection_sha256) or a full ledger recomputation anchors
    # content/metadata. Dual digests are still checked when supplied, but never
    # establish trusted_anchor on their own.
    if ledger is None and not trusted_anchor:
        _fail(
            "untrusted_projection_validation",
            "projection validation requires ledger= or expected_projection_sha256 "
            "(full projection/content digest); selected-IDs + omission-audit digests "
            "alone are not a trusted anchor",
        )
    if ledger is not None:
        validated = validate_gate_ledger(ledger)
        current_sha = _sha256_json(validated)
        if validated["revision"] != ledger_revision:
            _fail("stale_ledger_revision", "projection stale: ledger revision changed")
        if current_sha != ledger_sha:
            _fail("stale_ledger_sha256", "projection stale: ledger SHA changed")
        recomputed = project_gate_ledger_for_target(ledger, target=scope)
        if recomputed != doc:
            _fail("projection_mismatch", "projection does not match fresh target projection")
    return _deep_copy(doc)


# ---------------------------------------------------------------------------
# RepairMemoryHintsV1
# ---------------------------------------------------------------------------

_HINT_KEYS = frozenset(
    {
        "hint_id",
        "hint_type",
        "binary_sha256",
        "contract_sha256",
        "defect_class",
        "case_id",
        "episode_id",
        "skill_id",
        "attention_point",
        "lesson",
        "precondition",
        "behavior_change",
        "outcome",
        "evidence_refs",
        "reasons",
        "skill_ids",
        "gate_decision_sha256",
        "source_snapshot_sha256",
        "snapshot_sha256",
        "source_episode_ids",
        "gate_status",
    }
)
_REPAIR_HINT_KEYS = frozenset(
    {
        "hint_type",
        "canonical_hint_id",
        "episode_id",
        "skill_id",
        "case_id",
        "defect_class",
        "binary_sha256",
        "contract_sha256",
        "lesson",
        "attention_point",
        "precondition",
        "behavior_change",
        "outcome",
        "evidence_refs",
        "reasons",
        "gate_decision_sha256",
        "source_episode_ids",
    }
)
_HINTS_EXPORT_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "retrieval_kind",
        "snapshot_sha256",
        "skill_library_sha256",
        "ledger_sha256",
        "ledger_revision",
        "expires_at",
        "skill_expires_at",
        "lifecycle",
        "skill_lifecycle",
        "revoked",
        "revoked_at",
        "revocation_reason",
    }
)


def validate_repair_memory_hints(
    document: Any, *, allow_placeholders: bool = False
) -> dict[str, Any]:
    """Validate RepairMemoryHintsV1 (canonical #495 retrieval output)."""
    doc = _require_dict(document, "repair memory hints", "invalid_repair_memory_hints")
    if doc.get("kind") != REPAIR_MEMORY_HINTS_KIND:
        _fail("invalid_repair_memory_hints", "kind must be RepairMemoryHintsV1")
    required = {
        "kind",
        "authority",
        "snapshot_sha256",
        "skill_library_sha256",
        "ledger_sha256",
        "ledger_revision",
        "query",
        "scope",
        "hints",
        "repair_hints",
        "prompt_block",
        "prompt_hint_ids",
        "episode_ids",
        "skill_ids",
        "budget",
        "participation_proofs",
        "claims",
        "export_bundle",
        "block_mapping",
        "limitations",
    }
    missing = sorted(required - set(doc))
    if missing:
        _fail("invalid_repair_memory_hints", "missing keys: " + ", ".join(missing))
    unknown = sorted(
        set(doc)
        - (
            required
            | {
                "expires_at",
                "skill_expires_at",
                "lifecycle",
                "skill_lifecycle",
                "revoked",
                "revoked_at",
                "revocation_reason",
                "canonical_retrieval",
                "canonical_retrieval_raw",
                "scope_filtered_out_ids",
                "char_budget_skipped_ids",
            }
        )
    )
    if unknown:
        _fail("invalid_repair_memory_hints", "unexpected keys: " + ", ".join(unknown))

    def sha(value: Any, label: str, *, allow_none: bool = False) -> str | None:
        if value is None and allow_none:
            return None
        if allow_placeholders and value == "<sha256>":
            return value
        return _require_sha256(value, label, "invalid_repair_memory_hints")

    sha(doc["snapshot_sha256"], "snapshot_sha256")
    sha(doc["ledger_sha256"], "ledger_sha256")
    if doc["skill_library_sha256"] is not None:
        sha(doc["skill_library_sha256"], "skill_library_sha256")
    _require_str(doc["authority"], "authority", "invalid_repair_memory_hints")
    _require_int(
        doc["ledger_revision"], "ledger_revision", minimum=0, code="invalid_repair_memory_hints"
    )
    query = _require_dict(doc["query"], "query", "invalid_repair_memory_hints")
    if "binary_sha256" in query:
        sha(query["binary_sha256"], "query.binary_sha256")
    if "contract_sha256" in query:
        sha(query["contract_sha256"], "query.contract_sha256")
    if "defect_class" in query:
        _require_str(query["defect_class"], "query.defect_class", "invalid_repair_memory_hints")
    scope = _require_dict(doc["scope"], "scope", "invalid_repair_memory_hints")
    for field in ("binary_sha256", "contract_sha256"):
        if not allow_placeholders or scope.get(field) != "<sha256>":
            _require_sha256(scope.get(field), f"scope.{field}", "invalid_repair_memory_hints")
    _require_str(scope.get("defect_class"), "scope.defect_class", "invalid_repair_memory_hints")
    for flag in ("exact_binary", "same_contract", "same_defect_class"):
        if scope.get(flag) is not True:
            _fail("invalid_repair_memory_hints", f"scope.{flag} must be true")
    if scope.get("cross_binary_similarity_allowed") is not False:
        _fail("hidden_truth_forbidden", "scope.cross_binary_similarity_allowed must be false")
    hints = _require_list(doc["hints"], "hints", "invalid_repair_memory_hints")
    hint_ids: list[str] = []
    episode_ids: list[str] = []
    skill_ids: list[str] = []
    for index, raw in enumerate(hints):
        hint = _require_dict(raw, f"hints[{index}]", "invalid_repair_memory_hints")
        unknown_hint = sorted(set(hint) - _HINT_KEYS)
        if unknown_hint:
            _fail("invalid_hint", f"hints[{index}] unknown keys: " + ", ".join(unknown_hint))
        scan_hidden_truth(hint, mode="derived", path=f"hints[{index}]")
        hint_id = _require_str(hint.get("hint_id"), f"hints[{index}].hint_id", "invalid_hint")
        hint_ids.append(hint_id)
        hint_type = hint.get("hint_type")
        if hint_type not in ("episode", "skill"):
            _fail("invalid_hint", f"hints[{index}].hint_type invalid")
        hint_scope = {
            "binary_sha256": hint.get("binary_sha256"),
            "contract_sha256": hint.get("contract_sha256"),
            "defect_class": hint.get("defect_class"),
        }
        if allow_placeholders:
            for scope_field in ("binary_sha256", "contract_sha256"):
                if hint_scope[scope_field] == "<sha256>":
                    hint_scope[scope_field] = "a" * 64
        _validate_scope(hint_scope, f"hints[{index}]")
        if hint_type == "episode":
            episode_ids.append(hint_id)
            _require_str(hint.get("episode_id"), f"hints[{index}].episode_id", "invalid_hint")
            _require_str(hint.get("case_id"), f"hints[{index}].case_id", "invalid_hint")
            if not isinstance(hint.get("outcome"), dict):
                _fail("invalid_hint", f"hints[{index}].outcome must be object")
        else:
            skill_ids.append(hint_id)
            _require_str(hint.get("skill_id"), f"hints[{index}].skill_id", "invalid_hint")
            if "gate_decision_sha256" in hint:
                if not allow_placeholders or hint["gate_decision_sha256"] != "<sha256>":
                    sha(hint["gate_decision_sha256"], f"hints[{index}].gate_decision_sha256")
    if len(set(hint_ids)) != len(hint_ids):
        _fail("invalid_hint", "duplicate hint ids")
    repair_hints = _require_list(doc["repair_hints"], "repair_hints", "invalid_repair_memory_hints")
    if len(repair_hints) != len(hints):
        _fail("invalid_repair_memory_hints", "repair_hints length mismatch")
    for index, raw in enumerate(repair_hints):
        item = _require_dict(raw, f"repair_hints[{index}]", "invalid_repair_memory_hints")
        if not set(item).issubset(_REPAIR_HINT_KEYS):
            _fail("invalid_repair_memory_hints", f"repair_hints[{index}] keys invalid")
        _require_str(
            item.get("hint_type"), f"repair_hints[{index}].hint_type", "invalid_repair_memory_hints"
        )
        _require_str(
            item.get("canonical_hint_id"),
            f"repair_hints[{index}].canonical_hint_id",
            "invalid_repair_memory_hints",
        )
        if item["hint_type"] == "repair_episode":
            for required_field in ("episode_id", "case_id", "lesson", "attention_point", "outcome"):
                if required_field not in item:
                    _fail(
                        "invalid_repair_memory_hints",
                        f"repair_hints[{index}] missing {required_field}",
                    )
        elif item["hint_type"] == "repair_skill":
            for required_field in ("skill_id", "precondition", "behavior_change"):
                if required_field not in item:
                    _fail(
                        "invalid_repair_memory_hints",
                        f"repair_hints[{index}] missing {required_field}",
                    )
        else:
            _fail("invalid_repair_memory_hints", f"repair_hints[{index}].hint_type invalid")
    prompt_hint_ids = _require_list(
        doc["prompt_hint_ids"], "prompt_hint_ids", "invalid_repair_memory_hints"
    )
    if not all(isinstance(item, str) for item in prompt_hint_ids) or len(
        set(prompt_hint_ids)
    ) != len(prompt_hint_ids):
        _fail("invalid_repair_memory_hints", "prompt_hint_ids invalid")
    if not set(prompt_hint_ids).issubset(set(hint_ids)):
        _fail("invalid_repair_memory_hints", "prompt_hint_ids not subset of hint ids")
    if (
        _require_list(doc["episode_ids"], "episode_ids", "invalid_repair_memory_hints")
        != episode_ids
    ):
        _fail("invalid_repair_memory_hints", "episode_ids mismatch")
    if _require_list(doc["skill_ids"], "skill_ids", "invalid_repair_memory_hints") != skill_ids:
        _fail("invalid_repair_memory_hints", "skill_ids mismatch")
    prompt_block = (
        _require_str(doc["prompt_block"], "prompt_block", "invalid_repair_memory_hints")
        if doc["prompt_block"]
        else ""
    )
    if prompt_block:
        try:
            block = json.loads(prompt_block)
        except ValueError:
            _fail("invalid_prompt_block", "prompt_block is not JSON")
        if (
            not isinstance(block, dict)
            or block.get("kind") != REPAIR_MEMORY_HINT_BLOCK_KIND
            or block.get("schema_version") != 1
        ):
            _fail("invalid_prompt_block", "prompt_block kind/schema mismatch")
        if not isinstance(block.get("hints"), list) or block["hints"] != [
            hint for hint in hints if hint["hint_id"] in set(prompt_hint_ids)
        ]:
            _fail("invalid_prompt_block", "prompt_block hints mismatch")
    elif prompt_hint_ids:
        _fail("invalid_prompt_block", "prompt_hint_ids require non-empty prompt_block")
    budget = _require_dict(doc["budget"], "budget", "invalid_repair_memory_hints")
    if "attention_points_used" in budget and budget["attention_points_used"] != len(
        prompt_hint_ids
    ):
        _fail("invalid_budget", "attention_points_used mismatch")
    claims = _require_dict(doc["claims"], "claims", "invalid_repair_memory_hints")
    if claims.get("memory_retrieved") is not (bool(hints)):
        _fail("invalid_claims", "claims.memory_retrieved does not match hints")
    for flag in (
        "s3_complete",
        "v2_claim",
        "verified",
        "generalisation_claimed",
        "legacy_authority",
    ):
        if claims.get(flag) is not False:
            _fail("invalid_claims", f"claims.{flag} must be false")
    export_bundle = _require_dict(
        doc["export_bundle"], "export_bundle", "invalid_repair_memory_hints"
    )
    if set(export_bundle) != _HINTS_EXPORT_KEYS:
        _fail("invalid_export_bundle", "export_bundle keys mismatch")
    if (
        export_bundle.get("schema_version") != 1
        or export_bundle.get("kind") != "RepairMemoryHintsExportV1"
        or export_bundle.get("retrieval_kind") != REPAIR_MEMORY_HINTS_KIND
    ):
        _fail("invalid_export_bundle", "export_bundle kind/schema mismatch")
    for field in ("snapshot_sha256", "ledger_sha256"):
        if export_bundle.get(field) != doc[field]:
            _fail("invalid_export_bundle", f"export_bundle.{field} mismatch")
    if export_bundle.get("skill_library_sha256") != doc["skill_library_sha256"]:
        _fail("invalid_export_bundle", "export_bundle.skill_library_sha256 mismatch")
    if export_bundle.get("ledger_revision") != doc["ledger_revision"]:
        _fail("invalid_export_bundle", "export_bundle.ledger_revision mismatch")
    if doc.get("scope_filtered_out_ids") is not None:
        _require_list(
            doc["scope_filtered_out_ids"], "scope_filtered_out_ids", "invalid_repair_memory_hints"
        )
    if doc.get("char_budget_skipped_ids") is not None:
        _require_list(
            doc["char_budget_skipped_ids"], "char_budget_skipped_ids", "invalid_repair_memory_hints"
        )
    _require_list(
        doc["participation_proofs"], "participation_proofs", "invalid_repair_memory_hints"
    )
    _require_list(doc["limitations"], "limitations", "invalid_repair_memory_hints")
    _require_dict(doc["block_mapping"], "block_mapping", "invalid_repair_memory_hints")
    return _deep_copy(doc)
