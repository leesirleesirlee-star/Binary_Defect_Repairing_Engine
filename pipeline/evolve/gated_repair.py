"""SE-05: gated repair-path skill injection helpers and provenance (module:evolve).

Pure, opt-in SE-05 helpers that plug gate-approved skill snapshots into the
repair path without importing any other production module. The prompt builder
and the independent verifier verdict are injected by the caller (normal
RepairJobV1 wiring passes the public M4 prompt builder and the independent
verifier result through an allowed infra/jobs interface); this module imports
only the standard library and the same-module gate error.

Scope and contract:

- **Snapshot, not raw ledger.** build_gate_snapshot and validate_gate_snapshot
  bind the full gate ledger at an exact revision, the latest accepted gate
  revision, a canonical snapshot SHA-256, an expiry instant, a revocation
  lifecycle and a defect/contract/binary fingerprint. Every active skill must
  be proven gate-approved by an accepted gate history entry AND carry exact
  per-skill contract_sha256/binary_sha256 scope (64-hex lowercase) matching the
  snapshot target fingerprint; unscoped/ambiguous/cross-target skills fail
  closed (absent scope is never match-any); unapproved, retired, revoked, stale
  or resurrected skills fail closed.
- **Explicit double opt-in.** assemble_gated_expert_prompt only injects when
  enabled=True AND the explicit experimental=True flag are both supplied and a
  valid snapshot + repair_job_id are present. The default enabled=False and
  the A/B baseline arm call the injected prompt builder without attention
  points, so the prompt is byte-identical to current main.
- **Hard budgets.** Attention points are capped by count
  (DEFAULT_MAX_ATTENTION_POINTS) and by a deterministic token estimate
  (DEFAULT_MAX_INJECTION_TOKENS in snapshot mode); every overflow is a skipped
  row, never silent truncation.
- **Provenance.** The assembled prompt carries evolve_injection_provenance
  with gate/ledger revisions, snapshot SHA-256, fingerprint, injected skill
  ids, skipped rows, prompt and baseline prompt hashes, budget use, repair job
  id and a participation record. Participation never counts unused or
  unverified skills as success.
- **Independent verifier only.** mandatory_results_from_verdict accepts only a
  provenance-checked independent case-oracle verdict shape and maps required
  mandatory ids to booleans; missing, timed-out, not-run, duplicate or
  unmapped rows are False. The verifier itself is never imported or called
  here; its result is injected by the caller.
- **Immutable lifecycle.** This module never writes or mutates a ledger or
  snapshot. Retirement/rollback must arrive as a NEW immutable gate ledger
  revision (gate remains the sole ledger writer); old snapshots go stale when
  the caller expected revision advances, and a retired id cannot be
  resurrected as active.

**Normal RepairJobV1 wiring boundary / next step (out of scope here;**
**module:jobs/infra).** RepairJobV1 (Jobs/Service Guard) is the single normal
repair entry point. Its runner should load the approved snapshot plus expected
SHA/revision/config, call assemble_gated_expert_prompt (or
assemble_ab_gated_expert_prompt) with prompt_builder set to the public M4
prompt builder (e.g. pipeline.ai.prompt.build_prompt_from_sanitizer) and the
real repair_job_id/fingerprint, write prompt["evolve_injection_provenance"]
into job provenance, run fail-to-pass probes through the independent verifier,
bind results with mandatory_results_from_verdict, and record model use / plan
application / verifier verdict / cost into the downstream slots. app/GUI must
not import pipeline.evolve or compute verdicts; final plans still pass
contract, capability, deterministic patcher and the independent verifier.

**Pre-existing import-boundary residual (not changed by this PR).**
pipeline/evolve/repair_path.py currently imports pipeline.ai.prompt while
modules.json declares evolve may_depend_on=[]; changing repair_path.py would
fail check_import_boundaries until M1/Owner decides a governance/refactor fix
(modules.json dependency declaration or an allowed interface). This PR leaves
repair_path.py untouched and places the SE-05 helpers here with zero
cross-module imports; wiring them into repair_path/RepairJobV1 is the next
step once that boundary decision lands. No M4/M1/verifier/Jobs/app code is
modified here, and no production injection or live experiment is claimed.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from datetime import UTC, datetime
from typing import Any

from pipeline.evolve.gate import EvolveError

DEFAULT_MAX_ATTENTION_POINTS = 5

# SE-05: hard token budget for snapshot injection. Token counts use the same
# conservative deterministic estimate as the strategy prompt (~3 UTF-8 bytes
# per token) over each canonical attention-point object. Overflow is recorded
# as skipped rows; skill text is never silently truncated.
DEFAULT_MAX_INJECTION_TOKENS = 1024


def _validate_budget_limit(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise EvolveError(
            f"invalid injection budget: {value!r} (expected a non-negative int or None)"
        )
    return value


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def attention_point_token_cost(point: dict[str, Any]) -> int:
    """Conservative deterministic token estimate for one attention point.

    Uses the repository's strategy-prompt estimate (~3 UTF-8 bytes/token,
    rounded up with a minimum of 1) over the canonical JSON of the point so
    the budget is reproducible without a tokenizer or network call.
    """
    if not isinstance(point, dict):
        raise EvolveError("attention point is not an object")
    material = _canonical_json(point)
    return max(1, (len(material.encode("utf-8")) + 2) // 3)


def _budget_attention_points(
    points: list[dict[str, Any]],
    *,
    max_points: int,
    max_tokens: int | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Apply hard count and optional token budgets, recording every overflow."""
    injected: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    used_tokens = 0
    for index, point in enumerate(points):
        skill_id = point.get("skill_id")
        defect_class = point.get("defect_class")
        if index >= max_points:
            skipped.append(
                {
                    "skill_id": skill_id,
                    "defect_class": defect_class,
                    "skip_reason": (
                        "injection budget exceeded: at most "
                        f"{max_points} attention points per prompt"
                    ),
                }
            )
            continue
        if max_tokens is None:
            injected.append(point)
            continue
        cost = attention_point_token_cost(point)
        if used_tokens + cost <= max_tokens:
            injected.append(point)
            used_tokens += cost
        else:
            skipped.append(
                {
                    "skill_id": skill_id,
                    "defect_class": defect_class,
                    "skip_reason": (
                        "injection token budget exceeded: at most "
                        f"{max_tokens} tokens per prompt"
                    ),
                    "estimated_tokens": cost,
                }
            )
    return injected, skipped




# SE-05: gate-approved snapshot validation, provenance and A/B arms.
# ---------------------------------------------------------------------------

GATE_SNAPSHOT_SCHEMA_VERSION = 1
INJECTION_PROVENANCE_SCHEMA_VERSION = 1
AB_BASELINE_ARM = "baseline"
AB_EVOLVE_ARM = "evolve"
AB_ARMS = (AB_BASELINE_ARM, AB_EVOLVE_ARM)

_SHA256_TEXT = re.compile(r"[0-9a-f]{64}\Z")
_SCOPE_FIELDS = ("defect_class", "contract_sha256", "binary_sha256")
_SCOPE_ALIASES = {
    "defect_class": ("defect_class",),
    "contract_sha256": ("contract_sha256", "contract_fingerprint"),
    "binary_sha256": ("binary_sha256", "binary_fingerprint"),
}
_SNAPSHOT_NESTED_SCOPE_KEYS = ("fingerprint", "scope", "applies_to")


def _json_copy(value: Any) -> Any:
    try:
        return json.loads(json.dumps(value))
    except (TypeError, ValueError) as exc:
        raise EvolveError("value is not JSON-serializable") from exc


def _sha256_canonical(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _normalize_scope_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EvolveError(f"{name} must be a non-empty string")
    text = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", text):
        return text.lower()
    return text


def _normalize_sha256(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise EvolveError(f"{name} must be a 64-character hex SHA-256")
    text = value.strip().lower()
    if not _SHA256_TEXT.fullmatch(text):
        raise EvolveError(f"{name} must be a 64-character hex SHA-256")
    return text


def _mapping_scope(mapping: dict[str, Any], label: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for canonical, aliases in _SCOPE_ALIASES.items():
        values: list[str] = []
        for alias in aliases:
            if alias in mapping and mapping[alias] is not None:
                values.append(
                    _normalize_scope_text(mapping[alias], f"{label}.{alias}")
                )
        if not values:
            continue
        if len(set(values)) > 1:
            raise EvolveError(f"{label} has conflicting {canonical} values")
        found[canonical] = values[0]
    return found


def _snapshot_scope(snapshot: dict[str, Any]) -> dict[str, str]:
    found = _mapping_scope(snapshot, "snapshot")
    for key in _SNAPSHOT_NESTED_SCOPE_KEYS:
        nested = snapshot.get(key)
        if nested is None:
            continue
        if not isinstance(nested, dict):
            raise EvolveError(f"snapshot.{key} must be an object")
        nested_scope = _mapping_scope(nested, f"snapshot.{key}")
        for name, value in nested_scope.items():
            if name in found and found[name] != value:
                raise EvolveError(f"snapshot has conflicting {name} values")
            found[name] = value
    missing = [name for name in _SCOPE_FIELDS if name not in found]
    if missing:
        raise EvolveError(
            "snapshot is missing fingerprint field(s): " + ", ".join(missing)
        )
    return found


def _context_for_validation(
    *,
    defect_class: str | None = None,
    contract_sha256: str | None = None,
    binary_sha256: str | None = None,
    contract_fingerprint: str | None = None,
    binary_fingerprint: str | None = None,
    fingerprint: dict[str, Any] | None = None,
) -> dict[str, str]:
    context: dict[str, str] = {}
    if fingerprint is not None:
        if not isinstance(fingerprint, dict):
            raise EvolveError("fingerprint must be an object")
        context.update(_mapping_scope(fingerprint, "fingerprint"))
    explicit = (
        ("defect_class", defect_class),
        ("contract_sha256", contract_sha256),
        ("contract_sha256", contract_fingerprint),
        ("binary_sha256", binary_sha256),
        ("binary_sha256", binary_fingerprint),
    )
    for canonical, value in explicit:
        if value is None:
            continue
        normalized = _normalize_scope_text(value, canonical)
        if canonical in context and context[canonical] != normalized:
            raise EvolveError(f"conflicting {canonical} fingerprint")
        context[canonical] = normalized
    return context


def _resolve_injection_fingerprint(
    finding: Any,
    view: Any,
    *,
    contract_sha256: str | None = None,
    binary_sha256: str | None = None,
    contract_fingerprint: str | None = None,
    binary_fingerprint: str | None = None,
    fingerprint: dict[str, Any] | None = None,
) -> dict[str, str]:
    if not isinstance(finding, dict):
        raise EvolveError("finding is not an object for snapshot injection")
    defect = finding.get("defect_class")
    if not isinstance(defect, str) or not defect.strip():
        raise EvolveError("finding has no defect_class for snapshot injection")
    defect_value = _normalize_scope_text(defect, "finding.defect_class")
    context = _context_for_validation(
        contract_sha256=contract_sha256,
        binary_sha256=binary_sha256,
        contract_fingerprint=contract_fingerprint,
        binary_fingerprint=binary_fingerprint,
        fingerprint=fingerprint,
    )
    if "defect_class" in context and context["defect_class"] != defect_value:
        raise EvolveError("conflicting defect_class fingerprint")
    for label, source in (("finding", finding), ("view", view)):
        if not isinstance(source, dict):
            continue
        source_scope = _mapping_scope(source, label)
        for canonical, value in source_scope.items():
            if canonical == "defect_class":
                if value != defect_value:
                    raise EvolveError("conflicting defect_class fingerprint")
                continue
            if canonical in context and context[canonical] != value:
                raise EvolveError(f"conflicting {canonical} fingerprint")
            context[canonical] = value
    context["defect_class"] = defect_value
    missing = [name for name in _SCOPE_FIELDS if name not in context]
    if missing:
        raise EvolveError(
            "snapshot injection requires fingerprint field(s): " + ", ".join(missing)
        )
    return {name: context[name] for name in _SCOPE_FIELDS}


def _parse_utc_timestamp(value: Any, name: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise EvolveError(f"{name} must be an ISO-8601 timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise EvolveError(f"{name} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise EvolveError(f"{name} must include a timezone")
    return parsed.astimezone(UTC)


def _format_utc(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _resolve_now(now: datetime | str | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if isinstance(now, datetime):
        if now.tzinfo is None:
            raise EvolveError("now must include a timezone")
        return now.astimezone(UTC)
    if isinstance(now, str):
        return _parse_utc_timestamp(now, "now")
    raise EvolveError("now must be a timezone-aware datetime or ISO-8601 string")


def _check_optional_revision(value: Any, name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise EvolveError(f"{name} must be a non-negative int or None")
    return value


_HIDDEN_KEY_TOKENS = (
    "truth",
    "hidden",
    "expected",
    "golden",
    "answer",
    "sealed",
    "holdout",
    "training_data",
    "oracle",
    "label",
)
_OPAQUE_HISTORY_KEYS = (
    "gate",
    "payload",
    "decision",
    "critic_record",
    "participation",
    "attribution",
)


def _scan_hidden_truth(value: Any, path: str) -> None:
    """Reject hidden/truth keys in memory-copied/derived ledger structures."""
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise EvolveError(f"invalid ledger: {path} has a non-string key")
            lowered = key.lower().replace("-", "_")
            if lowered == "hidden_truth_included":
                if child is not False:
                    raise EvolveError(f"hidden truth forbidden: {path}.{key}")
                continue
            if lowered == "sealed_visible":
                if child is not False:
                    raise EvolveError(f"hidden truth forbidden: {path}.{key}")
                continue
            if any(token in lowered for token in _HIDDEN_KEY_TOKENS):
                raise EvolveError(f"hidden truth forbidden: {path}.{key}")
            _scan_hidden_truth(child, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _scan_hidden_truth(child, f"{path}[{index}]")


_OPAQUE_ALLOWED_KEYS = frozenset(
    {
        "label",
        "labels",
        "reason",
        "reasons",
        "case_id",
        "case_ids",
        "defect_class",
    }
)
_ZERO_WIDTH_CHARS = dict.fromkeys(
    map(
        ord,
        "\u00ad\u180e\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d"
        "\u202e\u2060\u2061\u2062\u2063\u2064\ufeff",
    )
)
_HOMOGLYPHS = str.maketrans(
    {
        "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
        "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ј": "j",
        "ѕ": "s", "ԁ": "d", "ӏ": "l", "ɡ": "g", "ʏ": "y",
        "α": "a", "β": "b", "ε": "e", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
        "χ": "x", "ι": "i", "κ": "k", "ν": "v", "μ": "m", "η": "n",
    }
)


def _decode_key_escapes(value: str) -> str:
    """Decode JSON/unicode escapes in a literal key/string (up to 2 layers)."""
    text = value
    for _ in range(2):
        if "\\u" not in text and "\\x" not in text and "\\/" not in text:
            break
        decoded = re.sub(
            r"\\u([0-9a-fA-F]{4})",
            lambda m: chr(int(m.group(1), 16)),
            text,
        )
        decoded = re.sub(
            r"\\x([0-9a-fA-F]{2})",
            lambda m: chr(int(m.group(1), 16)),
            decoded,
        )
        decoded = decoded.replace("\\/", "/")
        if decoded == text:
            break
        text = decoded
    return text


def _normalize_hidden_key(key: str) -> tuple[str, list[str]]:
    text = _decode_key_escapes(key)
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if ord(ch) not in _ZERO_WIDTH_CHARS)
    text = text.casefold().translate(_HOMOGLYPHS)
    normalized = re.sub(r"[^a-z0-9]+", "_", text).strip("_")
    tokens = [token for token in normalized.split("_") if token]
    return normalized, tokens


def _dangerous_hidden_key(key: str) -> tuple[bool, str]:
    normalized, tokens = _normalize_hidden_key(key)
    if "hidden_truth_included" in normalized:
        return True, "hidden_truth_included"
    if "sealed_visible" in normalized:
        return True, "sealed_visible"
    # Canonical HiddenTruthScanPolicyV1 stricter tokens (N2): reject any token
    # occurrence, including case/separator/NFKC/zero-width/homoglyph/escaped and
    # double-encoded forms. Legitimate reason/label/case-ID fields are handled
    # by the path allowlist before this check; case-map keys skip only the
    # direct key check and their values remain deep-scanned.
    for token in (
        "truth",
        "hidden",
        "expected",
        "golden",
        "gold",
        "answer",
        "sealed",
        "holdout",
        "training_data",
        "oracle",
    ):
        if token in tokens or token in normalized:
            return True, token
    if "training" in tokens and "data" in tokens:
        return True, "training_data"
    return False, normalized


def _decode_double_encoded_json(value: str) -> Any:
    text = value.strip()
    for _ in range(2):
        if not text or text[0] not in "{[\"":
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


def _scan_opaque_deep(value: Any, path: str, *, case_map: bool = False) -> None:
    """F1: deep hidden-truth scan inside opaque accepted maps.

    Canonical tokenizer: JSON/unicode-escape decode keys, NFKC, strip zero-width
    and format characters, homoglyph map, casefold, non-alnum -> '_'. Rejects
    hidden/truth/golden/oracle/answer_key/expected_*/training_data keys
    recursively (matching #495 expected classification), including keys embedded
    in double-encoded JSON strings. Legitimate reason/label/case-ID fields are
    allowed under the path allowlist; participation/attribution direct case-id
    maps allow arbitrary case-ID keys but their values are still deep-scanned.
    False hidden_truth_included/sealed_visible flags never bypass scanning.
    """
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise EvolveError(f"invalid ledger: {path} has a non-string key")
            normalized, _tokens = _normalize_hidden_key(key)
            child_path = f"{path}.{key}"
            if normalized in ("hidden_truth_included", "sealed_visible"):
                if child is not False:
                    raise EvolveError(f"hidden truth forbidden: {child_path}")
                # False flags do not bypass scanning of siblings/children.
                continue
            if case_map:
                # Direct key under participation/attribution is a case ID.
                _scan_opaque_deep(child, child_path, case_map=False)
                continue
            if normalized in _OPAQUE_ALLOWED_KEYS:
                # Allowlisted legitimate scalar metadata: scan nested structure
                # but do not decode/scan its plain string value as hidden JSON.
                if isinstance(child, (dict, list, tuple)):
                    _scan_opaque_deep(child, child_path, case_map=False)
                continue
            dangerous, _reason = _dangerous_hidden_key(key)
            if dangerous:
                raise EvolveError(f"hidden truth forbidden: {child_path}")
            if normalized in ("participation", "attribution") and isinstance(child, dict):
                _scan_opaque_deep(child, child_path, case_map=True)
                continue
            if isinstance(child, str):
                decoded = _decode_double_encoded_json(child)
                if decoded is not None:
                    _scan_opaque_deep(decoded, child_path, case_map=False)
                    continue
            _scan_opaque_deep(child, child_path, case_map=False)
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _scan_opaque_deep(child, f"{path}[{index}]", case_map=False)


def _ledger_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise EvolveError(f"invalid ledger: {name} must be a non-empty string")
    return value


def _ledger_sha(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SHA256_TEXT.fullmatch(value):
        raise EvolveError(f"invalid ledger: {name} must be a 64-lowercase-hex SHA-256")
    return value


def _ledger_rate(value: Any, name: str) -> Any:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvolveError(f"invalid ledger: {name} must be a number or null")
    return value


def _validate_skill_provenance(skill: dict[str, Any], skill_id: str) -> None:
    for field in ("source_ids", "evidence", "behavior_change_variants"):
        if field in skill:
            value = skill[field]
            if not isinstance(value, list) or not all(
                isinstance(item, str) and item for item in value
            ):
                raise EvolveError(
                    f"invalid ledger: active skill {skill_id!r} {field} invalid"
                )
    if "failure_signature" in skill:
        _ledger_str(skill["failure_signature"], f"skill {skill_id!r}.failure_signature")
    if "signature_sha256" in skill:
        _ledger_sha(skill["signature_sha256"], f"skill {skill_id!r}.signature_sha256")
    if "support" in skill:
        support = skill["support"]
        if isinstance(support, bool) or not isinstance(support, int) or support < 1:
            raise EvolveError(f"invalid ledger: active skill {skill_id!r} support invalid")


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


def _validate_critic_record_basic(
    critic: Any, name: str, *, proposal_sha256: str | None
) -> None:
    if not isinstance(critic, dict):
        raise EvolveError(f"invalid ledger: {name} must be an object")
    if "proposal_sha256" in critic:
        _ledger_sha(critic["proposal_sha256"], f"{name}.proposal_sha256")
        if proposal_sha256 is not None and critic["proposal_sha256"] != proposal_sha256:
            raise EvolveError(f"invalid ledger: {name}.proposal_sha256 does not bind proposal")
    if "record_id" in critic:
        _ledger_str(critic["record_id"], f"{name}.record_id")
    if "verdict" in critic and not isinstance(critic["verdict"], dict):
        raise EvolveError(f"invalid ledger: {name}.verdict must be an object")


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
_SOURCE_STR_KEYS = frozenset(
    {"source_proposal_id", "source_judge_id", "source_judge_version"}
)
_SOURCE_OBJECT_FIELDS = frozenset({"source_critic_record", "critic_source_binding"})
_SOURCE_ALLOWED_KEYS = _SOURCE_FLAT_KEYS | _SOURCE_OBJECT_FIELDS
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
_EVIDENCE_HASH_DOMAIN_KEYS = frozenset(
    {
        "critic_record_body_sha256",
        "critic_record_envelope_sha256",
        "gate_proposal_sha256",
        "gate_history_entry_sha256",
    }
)


def _validate_critic_source_keys(critic: dict[str, Any], name: str) -> None:
    present = {key for key in critic if key.startswith("source_")}
    unknown = sorted(present - (_SOURCE_FLAT_KEYS | {"source_critic_record"}))
    if unknown:
        raise EvolveError(
            f"invalid ledger: {name} unknown source_* provenance fields {unknown}"
        )
    if "critic_source_binding" in critic and not isinstance(
        critic["critic_source_binding"], dict
    ):
        raise EvolveError(f"invalid ledger: {name}.critic_source_binding must be an object")
    if "source_critic_record" in critic and not isinstance(
        critic["source_critic_record"], dict
    ):
        raise EvolveError(f"invalid ledger: {name}.source_critic_record must be an object")
    for key in present:
        value = critic[key]
        if key in _SOURCE_HEX_KEYS:
            _ledger_sha(value, f"{name}.{key}")
        elif key in _SOURCE_STR_KEYS:
            _ledger_str(value, f"{name}.{key}")


def _validate_source_critic_record(source: dict[str, Any], name: str) -> dict[str, str]:
    missing = sorted(_CRITIC_REQUIRED_KEYS - set(source))
    if missing:
        raise EvolveError(f"invalid ledger: {name} missing critic fields {missing}")
    unknown_source = sorted(key for key in source if key.startswith("source_"))
    if unknown_source:
        raise EvolveError(
            f"invalid ledger: {name} nested source record has unknown source_* fields "
            f"{unknown_source}"
        )
    if source.get("schema_version") != 1:
        raise EvolveError(f"invalid ledger: {name}.schema_version must be 1")
    if source.get("authority") != "critic_advisory_not_verifier":
        raise EvolveError(f"invalid ledger: {name}.authority invalid")
    if source.get("mode") != "production":
        raise EvolveError(f"invalid ledger: {name}.mode must be production")
    if source.get("judge_called") is not True:
        raise EvolveError(f"invalid ledger: {name}.judge_called must be true")
    if source.get("sealed_visible") is not False:
        raise EvolveError(f"invalid ledger: {name}.sealed_visible must be false")
    if "hidden_truth_included" in source and source.get("hidden_truth_included") is not False:
        raise EvolveError(f"invalid ledger: {name}.hidden_truth_included must be false")
    _ledger_str(source.get("judge_id"), f"{name}.judge_id")
    _ledger_str(source.get("judge_version"), f"{name}.judge_version")
    _ledger_str(source.get("proposal_id"), f"{name}.proposal_id")
    _ledger_sha(source.get("proposal_sha256"), f"{name}.proposal_sha256")
    _ledger_sha(source.get("record_id"), f"{name}.record_id")
    for field in ("prompt_sha256", "fit_evidence_sha256", "input_sha256", "output_sha256"):
        _ledger_sha(source.get(field), f"{name}.{field}")
    visible = source.get("visible_inputs")
    if not isinstance(visible, list) or not all(
        isinstance(item, str) and item for item in visible
    ):
        raise EvolveError(f"invalid ledger: {name}.visible_inputs invalid")
    verdict = source.get("verdict")
    if not isinstance(verdict, dict) or verdict.get("ok") is not True:
        raise EvolveError(f"invalid ledger: {name}.verdict must be approved")
    if verdict.get("stage") != "judge":
        raise EvolveError(f"invalid ledger: {name}.verdict.stage must be judge")
    _ledger_str(verdict.get("reason"), f"{name}.verdict.reason")
    if "output" in source and "raw_verdict" in source:
        if _sha256_canonical(source["output"]) != _sha256_canonical(source["raw_verdict"]):
            raise EvolveError(f"invalid ledger: {name} conflicting output/raw_verdict")
    raw = source["output"] if "output" in source else source.get("raw_verdict")
    raw_key: str | None = None
    if raw is not None:
        if not isinstance(raw, dict):
            raise EvolveError(f"invalid ledger: {name} raw output/raw_verdict is invalid")
        if _sha256_canonical(raw) != source["output_sha256"]:
            raise EvolveError(f"invalid ledger: {name}.output_sha256 does not bind raw output")
        raw_key = "output" if "output" in source else "raw_verdict"
        output_sha = _sha256_canonical(raw)
    else:
        # #497 top-level --critic-output path: nested source record may omit
        # output/raw_verdict; envelope output must bind source output_sha256.
        output_sha = source["output_sha256"]
    body = {key: source[key] for key in _CRITIC_REQUIRED_KEYS if key != "record_id"}
    body_hash = _sha256_canonical(body)
    if body_hash != source["record_id"]:
        raise EvolveError(f"invalid ledger: {name}.record_id does not bind source body")
    full_hash = _sha256_canonical(source)
    return {
        "body_hash": body_hash,
        "full_hash": full_hash,
        "output_sha256": output_sha,
        "raw_key": raw_key,
    }


def _validate_critic_source_binding(
    critic: dict[str, Any],
    entry: dict[str, Any],
    decision: dict[str, Any],
    name: str,
    *,
    critic_proposal_sha: str,
    gate_bound: bool,
) -> None:
    entry_proposal_sha = entry["proposal_sha256"]
    entry_source_keys = sorted(
        key for key in entry if key.startswith("source_")
    )
    if entry_source_keys:
        raise EvolveError(
            f"invalid ledger: {name} unknown entry source_* provenance fields {entry_source_keys}"
        )
    if not gate_bound:
        direct_keys = sorted(
            key
            for key in critic
            if key.startswith("source_") or key == "critic_source_binding"
        )
        if direct_keys:
            raise EvolveError(
                f"invalid ledger: {name} direct 484 merged-loop shape must not carry "
                f"source binding fields {direct_keys}"
            )
        if "critic_source_binding" in decision:
            raise EvolveError(
                f"invalid ledger: {name}.decision direct shape must not carry critic_source_binding"
            )
        evidence = decision.get("evidence")
        if isinstance(evidence, dict) and any(
            key.startswith("source_") or key in ("source_binding", "hash_domains")
            for key in evidence
        ):
            raise EvolveError(
                f"invalid ledger: {name}.decision.evidence direct shape must not carry "
                "source binding fields"
            )
        return
    required = _SOURCE_FLAT_KEYS | _SOURCE_OBJECT_FIELDS
    missing = sorted(required - set(critic))
    if missing:
        raise EvolveError(
            f"invalid ledger: {name}.critic_record gate-bound envelope missing source "
            f"binding fields {missing}"
        )
    source = critic["source_critic_record"]
    source_info = _validate_source_critic_record(
        source, f"{name}.critic_record.source_critic_record"
    )
    binding = critic["critic_source_binding"]
    if set(binding) != _SOURCE_BINDING_KEYS:
        missing_b = sorted(_SOURCE_BINDING_KEYS - set(binding))
        extra_b = sorted(set(binding) - _SOURCE_BINDING_KEYS)
        raise EvolveError(
            f"invalid ledger: {name}.critic_source_binding keys invalid "
            f"(missing={missing_b}, extra={extra_b})"
        )
    if binding.get("kind") != "CriticSourceBindingV1":
        raise EvolveError(f"invalid ledger: {name}.critic_source_binding.kind invalid")
    if binding.get("schema_version") != 1:
        raise EvolveError(
            f"invalid ledger: {name}.critic_source_binding.schema_version must be 1"
        )
    for key, value in binding.items():
        if key in ("kind", "schema_version"):
            continue
        if key in _SOURCE_HEX_KEYS:
            _ledger_sha(value, f"{name}.critic_source_binding.{key}")
        else:
            _ledger_str(value, f"{name}.critic_source_binding.{key}")
    for key in _SOURCE_FLAT_KEYS:
        if critic[key] != binding[key]:
            raise EvolveError(
                f"invalid ledger: {name}.critic_record.{key} does not bind binding.{key}"
            )
    for flat_key, source_key in (
        ("source_proposal_id", "proposal_id"),
        ("source_proposal_sha256", "proposal_sha256"),
        ("source_critic_record_id", "record_id"),
    ):
        if critic[flat_key] != source[source_key]:
            raise EvolveError(
                f"invalid ledger: {name}.{flat_key} does not bind source_critic_record.{source_key}"
            )
    if binding["source_critic_record_id"] != source_info["body_hash"]:
        raise EvolveError(
            f"invalid ledger: {name}.source_critic_record_id does not bind source body hash"
        )
    if binding["critic_record_body_sha256"] != source_info["body_hash"]:
        raise EvolveError(
            f"invalid ledger: {name}.critic_source_binding.critic_record_body_sha256 mismatch"
        )
    if critic["source_critic_record_sha256"] != source_info["full_hash"]:
        raise EvolveError(
            f"invalid ledger: {name}.source_critic_record_sha256 does not bind source record"
        )
    if binding["critic_record_envelope_sha256"] != source_info["full_hash"]:
        raise EvolveError(
            f"invalid ledger: {name}.critic_source_binding.critic_record_envelope_sha256 mismatch"
        )
    relations = (
        ("source_fit_evidence_sha256", "fit_evidence_sha256", "fit_evidence_sha256", "fit"),
        ("source_output_sha256", None, "output_sha256", "output"),
        ("source_judge_id", "judge_id", "judge_id", "judge_id"),
        ("source_judge_version", "judge_version", "judge_version", "judge_version"),
        ("source_prompt_sha256", "prompt_sha256", "prompt_sha256", "prompt"),
    )
    for flat_key, source_key, envelope_key, label in relations:
        if flat_key == "source_output_sha256":
            if critic[flat_key] != source_info["output_sha256"] or (
                critic[flat_key] != critic[envelope_key]
            ):
                raise EvolveError(
                    f"invalid ledger: {name}.{flat_key} does not bind source/envelope output"
                )
            continue
        if critic[flat_key] != source[source_key] or critic[flat_key] != critic[envelope_key]:
            raise EvolveError(
                f"invalid ledger: {name}.{flat_key} does not bind source/envelope {label}"
            )
    if source_info["raw_key"] is None:
        if (
            critic["output_sha256"] != source["output_sha256"]
            or _sha256_canonical(critic["output"]) != source["output_sha256"]
        ):
            raise EvolveError(
                f"invalid ledger: {name}.critic_record.output does not bind source output_sha256"
            )
    else:
        source_raw = source[source_info["raw_key"]]
        if _sha256_canonical(source_raw) != _sha256_canonical(critic["output"]):
            raise EvolveError(
                f"invalid ledger: {name}.critic_record.output does not bind source critic output"
            )
    gate_sha = _sha256_canonical(entry["payload"])
    if gate_sha != entry_proposal_sha or gate_sha != critic_proposal_sha:
        raise EvolveError(f"invalid ledger: {name} gate proposal hash domain mismatch")
    if binding["gate_proposal_sha256"] != gate_sha:
        raise EvolveError(
            f"invalid ledger: {name}.critic_source_binding.gate_proposal_sha256 mismatch"
        )
    history_core = {
        key: value for key, value in entry.items() if key not in ("decision", "critic_record")
    }
    history_sha = _sha256_canonical(history_core)
    if binding["gate_history_entry_sha256"] != history_sha:
        raise EvolveError(
            f"invalid ledger: {name}.critic_source_binding.gate_history_entry_sha256 mismatch"
        )
    if decision.get("critic_source_binding") != binding:
        raise EvolveError(
            f"invalid ledger: {name}.decision.critic_source_binding does not bind critic binding"
        )
    decision_source_keys = sorted(
        key for key in decision if key.startswith("source_") and key != "source_proposal_sha256"
    )
    if decision_source_keys:
        raise EvolveError(
            f"invalid ledger: {name}.decision unknown source_* provenance fields "
            f"{decision_source_keys}"
        )
    evidence = decision.get("evidence")
    if not isinstance(evidence, dict):
        raise EvolveError(
            f"invalid ledger: {name}.decision.evidence source binding is required"
        )
    if evidence.get("source_binding") != binding:
        raise EvolveError(
            f"invalid ledger: {name}.decision.evidence.source_binding does not bind binding"
        )
    expected_domains = {
        "critic_record_body_sha256": source_info["body_hash"],
        "critic_record_envelope_sha256": source_info["full_hash"],
        "gate_proposal_sha256": gate_sha,
        "gate_history_entry_sha256": history_sha,
    }
    if evidence.get("hash_domains") != expected_domains:
        raise EvolveError(
            f"invalid ledger: {name}.decision.evidence.hash_domains mismatch"
        )
    evidence_source_keys = {
        key
        for key in evidence
        if key.startswith("source_") and key != "source_binding"
    }
    unknown_evidence = sorted(evidence_source_keys - _EVIDENCE_SOURCE_KEYS)
    if unknown_evidence:
        raise EvolveError(
            f"invalid ledger: {name}.decision.evidence unknown source_* provenance fields "
            f"{unknown_evidence}"
        )
    # source_proposal_id in evidence is canonical and validated when present
    # (accepted optionally for #497 versions that emit it; #497 b323f08+ emits
    # it, later heads may omit it). All other 8 source_* fields are required.
    missing_evidence = sorted(
        (_EVIDENCE_SOURCE_KEYS - {"source_proposal_id"}) - evidence_source_keys
    )
    if missing_evidence:
        raise EvolveError(
            f"invalid ledger: {name}.decision.evidence missing source binding fields "
            f"{missing_evidence}"
        )
    for key in _EVIDENCE_SOURCE_KEYS & evidence_source_keys:
        if evidence[key] != binding[key]:
            raise EvolveError(
                f"invalid ledger: {name}.decision.evidence.{key} does not bind binding"
            )


def _validate_production_critic_record(critic: Any, name: str) -> None:
    """NF-2: injectable skills require a real approved production critic record."""
    if not isinstance(critic, dict):
        raise EvolveError(f"invalid ledger: {name} must be an object")
    missing = sorted(_CRITIC_REQUIRED_KEYS - set(critic))
    if missing:
        raise EvolveError(f"invalid ledger: {name} missing critic fields {missing}")
    if critic.get("schema_version") != 1:
        raise EvolveError(f"invalid ledger: {name}.schema_version must be 1")
    if critic.get("authority") != "critic_advisory_not_verifier":
        raise EvolveError(
            f"invalid ledger: {name}.authority must be critic_advisory_not_verifier "
            "(gate-only provenance is not injectable critic approval)"
        )
    if critic.get("mode") != "production":
        raise EvolveError(
            f"invalid ledger: {name}.mode must be production "
            "(gate_only is not injectable critic approval)"
        )
    if critic.get("judge_called") is not True:
        raise EvolveError(f"invalid ledger: {name}.judge_called must be true")
    if critic.get("sealed_visible") is not False:
        raise EvolveError(f"invalid ledger: {name}.sealed_visible must be false")
    if "hidden_truth_included" in critic and critic.get("hidden_truth_included") is not False:
        raise EvolveError(f"invalid ledger: {name}.hidden_truth_included must be false")
    _ledger_str(critic.get("judge_id"), f"{name}.judge_id")
    _ledger_str(critic.get("judge_version"), f"{name}.judge_version")
    _ledger_str(critic.get("proposal_id"), f"{name}.proposal_id")
    _ledger_sha(critic.get("proposal_sha256"), f"{name}.proposal_sha256")
    _ledger_sha(critic.get("record_id"), f"{name}.record_id")
    for field in ("prompt_sha256", "fit_evidence_sha256", "input_sha256", "output_sha256"):
        _ledger_sha(critic.get(field), f"{name}.{field}")
    visible = critic.get("visible_inputs")
    if not isinstance(visible, list) or not all(
        isinstance(item, str) and item for item in visible
    ):
        raise EvolveError(f"invalid ledger: {name}.visible_inputs must be a list of strings")
    verdict = critic.get("verdict")
    if not isinstance(verdict, dict):
        raise EvolveError(f"invalid ledger: {name}.verdict must be an object")
    if verdict.get("ok") is not True:
        raise EvolveError(f"invalid ledger: {name}.verdict.ok must be true for approved critic")
    if verdict.get("stage") != "judge":
        raise EvolveError(f"invalid ledger: {name}.verdict.stage must be judge")
    _ledger_str(verdict.get("reason"), f"{name}.verdict.reason")
    output = critic.get("output")
    if not isinstance(output, dict):
        raise EvolveError(f"invalid ledger: {name}.output raw critic output is required")
    if _sha256_canonical(output) != critic["output_sha256"]:
        raise EvolveError(f"invalid ledger: {name}.output_sha256 does not bind raw output")
    candidates = [
        {k: v for k, v in critic.items() if k not in ({"record_id"} | _CRITIC_OUTPUT_KEYS)},
        {k: critic[k] for k in _CRITIC_REQUIRED_KEYS if k != "record_id"},
    ]
    if not any(_sha256_canonical(body) == critic["record_id"] for body in candidates):
        raise EvolveError(
            f"invalid ledger: {name}.record_id does not match canonical critic record body"
        )
    _validate_critic_source_keys(critic, name)


def _validate_accepted_gate_entry(entry: dict[str, Any], index: int) -> list[str]:
    name = f"history[{index}]"
    gate = entry.get("gate")
    if not isinstance(gate, dict):
        raise EvolveError(f"invalid ledger: {name}.gate must be an object")
    if gate.get("accepted") is not True or entry.get("accepted") is not True:
        raise EvolveError(f"invalid ledger: {name} accepted/gate mismatch")
    for rate_key in ("baseline_rate", "candidate_rate"):
        if rate_key not in entry or rate_key not in gate:
            raise EvolveError(f"invalid ledger: {name}.{rate_key} required")
        entry_rate = _ledger_rate(entry[rate_key], f"{name}.{rate_key}")
        gate_rate = _ledger_rate(gate[rate_key], f"{name}.gate.{rate_key}")
        if entry_rate != gate_rate:
            raise EvolveError(f"invalid ledger: {name}.{rate_key} does not match gate")
    proposal_sha = _ledger_sha(entry.get("proposal_sha256"), f"{name}.proposal_sha256")
    _ledger_str(entry.get("heldout_id"), f"{name}.heldout_id")
    reasons = entry.get("reasons")
    if not isinstance(reasons, list) or not all(
        isinstance(reason, str) and reason for reason in reasons
    ):
        raise EvolveError(f"invalid ledger: {name}.reasons must be a list of strings")
    accepted_changes = entry.get("accepted_changes")
    if not isinstance(accepted_changes, dict):
        raise EvolveError(f"invalid ledger: {name}.accepted_changes must be an object")
    for key, value_type in (
        ("decision", dict),
        ("critic_record", dict),
        ("retired", list),
        ("attribution", dict),
        ("participation", dict),
    ):
        if key in entry and not isinstance(entry[key], value_type):
            raise EvolveError(f"invalid ledger: {name}.{key} type invalid")
    hypotheses = accepted_changes.get("hypotheses")
    if (
        not isinstance(hypotheses, list)
        or not hypotheses
        or not all(isinstance(item, str) and item for item in hypotheses)
    ):
        raise EvolveError(
            f"invalid ledger: {name}.accepted_changes.hypotheses invalid"
        )
    if len(set(hypotheses)) != len(hypotheses):
        raise EvolveError(
            f"invalid ledger: {name}.accepted_changes.hypotheses duplicate"
        )
    if "routes" in accepted_changes and not isinstance(
        accepted_changes["routes"], list
    ):
        raise EvolveError(f"invalid ledger: {name}.accepted_changes.routes invalid")
    payload = entry.get("payload")
    if not isinstance(payload, dict):
        raise EvolveError(
            f"accepted history {name} payload provenance is required (object)"
        )
    if _sha256_canonical(payload) != proposal_sha:
        raise EvolveError(f"invalid ledger: {name} proposal_sha256 does not bind payload")
    payload_hypotheses = payload.get("hypotheses")
    if not isinstance(payload_hypotheses, list) or not all(
        isinstance(item, dict) for item in payload_hypotheses
    ):
        raise EvolveError(f"invalid ledger: {name}.payload.hypotheses invalid")
    payload_ids = [item.get("id") for item in payload_hypotheses]
    if payload_ids != hypotheses:
        raise EvolveError(
            f"invalid ledger: {name} accepted_changes.hypotheses does not match payload"
        )
    critic = entry.get("critic_record")
    if not isinstance(critic, dict):
        raise EvolveError(
            f"accepted history {name} critic_record provenance is required (object)"
        )
    _validate_production_critic_record(critic, f"{name}.critic_record")
    critic_proposal_sha = critic["proposal_sha256"]
    # NF-1/F2: direct #484 merged-loop shape (critic_proposal_sha != entry
    # proposal) has no source envelope; #497 gate-bound envelope requires
    # CriticSourceBindingV1, validated after decision provenance below.
    decision = entry.get("decision")
    if not isinstance(decision, dict):
        raise EvolveError(
            f"accepted history {name} decision provenance is required (object)"
        )
    if decision.get("payload") != payload:
        raise EvolveError(f"invalid ledger: {name}.decision.payload mismatch")
    decision_critic = decision.get("critic_record")
    if not isinstance(decision_critic, dict) or any(
        decision_critic.get(field) != critic.get(field)
        for field in ("record_id", "proposal_sha256", "verdict")
    ):
        raise EvolveError(f"invalid ledger: {name}.decision.critic_record mismatch")
    if decision.get("source_proposal_sha256") != critic_proposal_sha:
        raise EvolveError(
            f"invalid ledger: {name}.decision.source_proposal_sha256 must bind "
            "critic_record.proposal_sha256"
        )
    if decision.get("stage") != "gate":
        raise EvolveError(
            f"invalid ledger: {name}.decision.stage must be 'gate' "
            "(canonical accepted decision stage)"
        )
    if "merged_stats" in decision and not isinstance(decision["merged_stats"], dict):
        raise EvolveError(f"invalid ledger: {name}.decision.merged_stats invalid")
    _validate_critic_source_binding(
        critic,
        entry,
        decision,
        name,
        critic_proposal_sha=critic_proposal_sha,
        gate_bound=critic_proposal_sha == proposal_sha,
    )
    return hypotheses


def _validate_rejected_gate_entry(entry: dict[str, Any], index: int) -> None:
    name = f"history[{index}]"
    gate = entry.get("gate")
    if not isinstance(gate, dict):
        raise EvolveError(f"invalid ledger: {name}.gate must be an object")
    if gate.get("accepted") is not False or entry.get("accepted") is not False:
        raise EvolveError(f"invalid ledger: {name} accepted/gate mismatch")
    for rate_key in ("baseline_rate", "candidate_rate"):
        if rate_key not in entry or rate_key not in gate:
            raise EvolveError(f"invalid ledger: {name}.{rate_key} required")
        entry_rate = _ledger_rate(entry[rate_key], f"{name}.{rate_key}")
        gate_rate = _ledger_rate(gate[rate_key], f"{name}.gate.{rate_key}")
        if entry_rate != gate_rate:
            raise EvolveError(f"invalid ledger: {name}.{rate_key} does not match gate")
    _ledger_sha(entry.get("proposal_sha256"), f"{name}.proposal_sha256")
    _ledger_str(entry.get("heldout_id"), f"{name}.heldout_id")
    reasons = entry.get("reasons")
    if not isinstance(reasons, list) or not all(
        isinstance(reason, str) and reason for reason in reasons
    ):
        raise EvolveError(f"invalid ledger: {name}.reasons must be a list of strings")
    if "accepted_changes" in entry:
        raise EvolveError(
            f"invalid ledger: {name}.accepted_changes is invalid on a rejected gate entry"
        )
    for key, value_type in (
        ("decision", dict),
        ("critic_record", dict),
        ("retired", list),
        ("attribution", dict),
        ("participation", dict),
    ):
        if key in entry and not isinstance(entry[key], value_type):
            raise EvolveError(f"invalid ledger: {name}.{key} type invalid")
    if "payload" in entry:
        if not isinstance(entry["payload"], dict):
            raise EvolveError(f"invalid ledger: {name}.payload must be an object")
        if _sha256_canonical(entry["payload"]) != entry["proposal_sha256"]:
            raise EvolveError(f"invalid ledger: {name} proposal_sha256 does not bind payload")
    if "critic_record" in entry:
        _validate_critic_record_basic(
            entry["critic_record"],
            f"{name}.critic_record",
            proposal_sha256=None,
        )
    if "decision" in entry:
        decision = entry["decision"]
        if not isinstance(decision, dict):
            raise EvolveError(f"invalid ledger: {name}.decision must be an object")
        if "payload" in decision and "payload" in entry and decision["payload"] != entry["payload"]:
            raise EvolveError(f"invalid ledger: {name}.decision.payload mismatch")
        if "critic_record" in decision and "critic_record" in entry:
            decision_critic = decision["critic_record"]
            critic = entry["critic_record"]
            if not isinstance(decision_critic, dict) or any(
                decision_critic.get(field) != critic.get(field)
                for field in ("record_id", "proposal_sha256", "verdict")
            ):
                raise EvolveError(f"invalid ledger: {name}.decision.critic_record mismatch")


def _validate_rejection_entry(entry: dict[str, Any], index: int) -> None:
    name = f"history[{index}]"
    if entry.get("accepted") is not False:
        raise EvolveError(f"invalid ledger: {name} rejection must be accepted=false")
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
        raise EvolveError(
            f"invalid ledger: {name} rejection has disallowed keys {sorted(extra)}"
        )
    if "stage" not in entry:
        raise EvolveError(f"invalid ledger: {name}.stage required")
    _ledger_str(entry.get("stage"), f"{name}.stage")
    if "payload" not in entry:
        raise EvolveError(f"invalid ledger: {name}.payload required")
    proposal_sha = _ledger_sha(entry.get("proposal_sha256"), f"{name}.proposal_sha256")
    _ledger_str(entry.get("heldout_id"), f"{name}.heldout_id")
    if entry.get("baseline_rate") is not None or entry.get("candidate_rate") is not None:
        raise EvolveError(f"invalid ledger: {name} rejection rates must be null")
    reasons = entry.get("reasons")
    if not isinstance(reasons, list) or not reasons or not all(
        isinstance(reason, str) and reason for reason in reasons
    ):
        raise EvolveError(
            f"invalid ledger: {name} rejection reasons must be a non-empty list of strings"
        )
    if "critic_record" in entry:
        _validate_critic_record_basic(
            entry["critic_record"],
            f"{name}.critic_record",
            proposal_sha256=proposal_sha,
        )
    if _sha256_canonical(entry["payload"]) != proposal_sha:
        raise EvolveError(
            f"invalid ledger: {name} rejection proposal_sha256 does not bind payload"
        )


def _ledger_gate_approval(ledger: Any) -> dict[str, Any]:
    """Validate the full gate ledger and prove every active skill is gate-approved.

    Mirrors the #495 gate-ledger provenance rules without importing unmerged
    modules: gate history entries require a gate object/rates/decision/critic/
    payload provenance and accepted_changes; record_rejection entries require
    strict shape/stage/payload hash/critic_record and are never accepted
    approvals; hidden-truth keys are rejected in memory-copied/derived fields
    while opaque raw critic/payload maps are allowed (except explicit truth/
    visibility flags); active skills require non-empty precondition/
    behavior_change, validated provenance fields and exact F3 scope.
    """
    if not isinstance(ledger, dict):
        raise EvolveError("invalid ledger: not an object")
    ledger_schema = ledger.get("schema_version")
    if isinstance(ledger_schema, bool) or ledger_schema != 1:
        raise EvolveError("invalid ledger: schema_version must be 1")
    revision = ledger.get("revision")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
        raise EvolveError("invalid ledger revision")
    if ledger.get("revoked") is True or ledger.get("revoked_at") is not None:
        raise EvolveError("snapshot ledger is revoked")
    status = ledger.get("status")
    if status is not None and status not in ("active", "approved"):
        raise EvolveError(f"snapshot ledger status is not approved: {status!r}")
    active = ledger.get("active_skills")
    retired = ledger.get("retired_skills")
    history = ledger.get("history")
    if (
        not isinstance(active, list)
        or not isinstance(retired, list)
        or not isinstance(history, list)
    ):
        raise EvolveError(
            "invalid ledger: active_skills/retired_skills/history must be lists"
        )
    # Scoped hidden-truth scan: top-level metadata, active/retired/revoked
    # skills are memory-copied/derived; opaque gate/critic/rejection payloads
    # and case-id maps are allowed raw fields (only explicit flags must be false).
    for key, value in ledger.items():
        if key in ("active_skills", "retired_skills", "revoked_skills", "history"):
            continue
        _scan_hidden_truth({key: value}, "ledger")
    retired_ids: set[str] = set()
    ever_retired: set[str] = set()
    for row in retired:
        if not isinstance(row, dict):
            raise EvolveError("invalid ledger: retired skill is not an object")
        skill_id = row.get("id")
        if not isinstance(skill_id, str) or not skill_id:
            raise EvolveError("invalid ledger: retired skill has no id")
        if skill_id in retired_ids:
            raise EvolveError(f"invalid ledger: duplicate retired skill {skill_id!r}")
        if row.get("status") not in ("retired", "revoked"):
            raise EvolveError(f"invalid ledger: retired skill {skill_id!r} status")
        _scan_hidden_truth(row, f"ledger.retired_skills[{skill_id!r}]")
        retired_ids.add(skill_id)
        ever_retired.add(skill_id)
    revoked_rows = ledger.get("revoked_skills")
    if revoked_rows is not None:
        if not isinstance(revoked_rows, list):
            raise EvolveError("invalid ledger: revoked_skills must be a list")
        for row in revoked_rows:
            if not isinstance(row, dict):
                raise EvolveError("invalid ledger: revoked skill is not an object")
            _ledger_str(row.get("id"), "revoked skill id")
            _scan_hidden_truth(row, "ledger.revoked_skills")
    approvals: set[tuple[int, str]] = set()
    accepted_revisions: set[int] = set()
    history_revisions: set[int] = set()
    for index, entry in enumerate(history):
        if not isinstance(entry, dict):
            raise EvolveError("invalid ledger: history entry is not an object")
        entry_revision = entry.get("revision")
        if (
            isinstance(entry_revision, bool)
            or not isinstance(entry_revision, int)
            or entry_revision < 1
        ):
            raise EvolveError("invalid ledger: history revision must be >= 1")
        if entry_revision in history_revisions:
            raise EvolveError(
                f"invalid ledger: duplicate history revision {entry_revision}"
            )
        history_revisions.add(entry_revision)
        if entry_revision > revision:
            raise EvolveError(
                f"invalid ledger: history revision {entry_revision} exceeds ledger revision"
            )
        # History entry-level hidden scan; F1 deep-scans opaque subtrees too.
        for key, value in entry.items():
            if key in _OPAQUE_HISTORY_KEYS:
                _scan_opaque_deep(
                    value,
                    f"ledger.history[{index}].{key}",
                    case_map=key in ("participation", "attribution"),
                )
            else:
                _scan_hidden_truth({key: value}, f"ledger.history[{index}]")
        accepted = entry.get("accepted")
        if not isinstance(accepted, bool):
            raise EvolveError(f"invalid ledger: history[{index}].accepted must be boolean")
        retired_here = entry.get("retired")
        if retired_here is not None:
            if not isinstance(retired_here, list) or not all(
                isinstance(item, str) and item for item in retired_here
            ):
                raise EvolveError(
                    f"invalid ledger: history[{index}].retired must be a list of strings"
                )
            for retired_id in retired_here:
                ever_retired.add(retired_id)
        has_gate = "gate" in entry
        looks_rejection = "stage" in entry or "payload" in entry
        if has_gate:
            if accepted:
                hypotheses = _validate_accepted_gate_entry(entry, index)
                accepted_revisions.add(entry_revision)
                for skill_id in hypotheses:
                    approvals.add((entry_revision, skill_id))
            else:
                _validate_rejected_gate_entry(entry, index)
        elif looks_rejection:
            _validate_rejection_entry(entry, index)
        else:
            raise EvolveError(
                f"invalid ledger: history[{index}] must be gate-evaluated (gate) or "
                "record_rejection (stage/payload); gate-less accepted history is invalid"
            )
    if history_revisions != set(range(1, revision + 1)):
        raise EvolveError(
            "invalid ledger: history revisions must be contiguous 1.."
            f"{revision}, got {sorted(history_revisions)}"
        )
    if not accepted_revisions:
        raise EvolveError("snapshot ledger has no accepted gate approval")
    active_ids: set[str] = set()
    for skill in active:
        if not isinstance(skill, dict):
            raise EvolveError("invalid ledger: active skill is not an object")
        skill_id = skill.get("id")
        if not isinstance(skill_id, str) or not skill_id:
            raise EvolveError("invalid ledger: active skill has no id")
        if skill_id in active_ids:
            raise EvolveError(f"invalid ledger: duplicate active skill {skill_id!r}")
        _scan_hidden_truth(skill, f"ledger.active_skills[{skill_id!r}]")
        if skill.get("status") != "active":
            raise EvolveError(f"active skill {skill_id!r} does not have active status")
        if skill.get("revoked") is True or skill.get("revoked_at") is not None:
            raise EvolveError(f"active skill {skill_id!r} is revoked")
        if skill_id in ever_retired:
            raise EvolveError(
                f"retired skill {skill_id!r} cannot be resurrected as active"
            )
        defect = skill.get("defect_class")
        if not isinstance(defect, str) or not defect:
            raise EvolveError(f"active skill {skill_id!r} has no defect_class")
        added = skill.get("added_revision")
        if isinstance(added, bool) or not isinstance(added, int) or added < 1:
            raise EvolveError(f"active skill {skill_id!r} has no gate revision")
        if (added, skill_id) not in approvals:
            raise EvolveError(f"active skill {skill_id!r} is not gate-approved")
        _ledger_str(skill.get("precondition"), f"active skill {skill_id!r} precondition")
        _ledger_str(
            skill.get("behavior_change"), f"active skill {skill_id!r} behavior_change"
        )
        _validate_skill_provenance(skill, skill_id)
        # F3: every active skill must carry exact per-skill contract/binary
        # scope. Absent/unscoped, malformed or ambiguous aliases fail closed;
        # missing scope is never treated as match-any.
        _active_skill_scope(skill)
        active_ids.add(skill_id)
    return {
        "gate_revision": max(accepted_revisions),
        "ledger_revision": revision,
        "active_ids": active_ids,
        "retired_ids": ever_retired,
    }


def _active_skill_scope(skill: dict[str, Any]) -> dict[str, str]:
    """Return the required exact contract/binary scope of an active skill.

    F3 fail-closed rule: active skills MUST carry canonical contract_sha256 and
    binary_sha256 fields (64-hex SHA-256, normalized to lowercase). Missing,
    empty, non-SHA or wildcard values fail closed instead of matching any
    target. Optional legacy aliases are accepted only when they do not
    conflict with the canonical fields; alias-only scope is rejected as
    unscoped and conflicting aliases are rejected as ambiguous.
    """
    skill_id = skill.get("id")
    scope: dict[str, str] = {}
    for canonical, aliases in (
        ("contract_sha256", ("contract_sha256", "contract_fingerprint")),
        ("binary_sha256", ("binary_sha256", "binary_fingerprint")),
    ):
        if canonical not in skill or skill.get(canonical) is None:
            raise EvolveError(
                f"active skill {skill_id!r} is missing {canonical} scope "
                "(absent scope is not match-any)"
            )
        raw = skill[canonical]
        if not isinstance(raw, str) or not raw.strip():
            raise EvolveError(
                f"active skill {skill_id!r} {canonical} scope must be a "
                "64-character hex SHA-256"
            )
        normalized = _normalize_scope_text(raw, f"skill {skill_id!r} {canonical}")
        if not _SHA256_TEXT.fullmatch(normalized):
            raise EvolveError(
                f"active skill {skill_id!r} {canonical} scope must be a "
                "64-character hex SHA-256"
            )
        for alias in aliases[1:]:
            if alias in skill and skill[alias] is not None:
                alias_value = _normalize_scope_text(
                    skill[alias], f"skill {skill_id!r} {alias}"
                )
                if alias_value != normalized:
                    raise EvolveError(
                        f"active skill {skill_id!r} has conflicting or ambiguous "
                        f"{canonical} scope values"
                    )
        scope[canonical] = normalized
    return scope


def _validate_active_skill_scopes(
    ledger: dict[str, Any], scope: dict[str, str]
) -> None:
    """Require every active skill scope to match the target contract/binary.

    A snapshot is target-scoped: an active skill approved for another binary or
    contract must not be bundled into (or selected from) a snapshot minted for
    this target. Unscoped or ambiguous skills are rejected by
    _active_skill_scope first.
    """
    for skill in ledger["active_skills"]:
        skill_scope = _active_skill_scope(skill)
        for canonical in ("contract_sha256", "binary_sha256"):
            if skill_scope[canonical] != scope[canonical]:
                raise EvolveError(
                    f"active skill {skill.get('id')!r} {canonical} scope does not "
                    "match snapshot target"
                )


def _skill_scope_matches(skill: dict[str, Any], scope: dict[str, str]) -> bool:
    """Exact target contract/binary match; never match-any."""
    skill_scope = _active_skill_scope(skill)
    return all(
        skill_scope[canonical] == scope[canonical]
        for canonical in ("contract_sha256", "binary_sha256")
    )


def _select_gate_skills(
    snapshot: dict[str, Any], scope: dict[str, str]
) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for skill in snapshot["ledger"]["active_skills"]:
        if skill.get("defect_class") != scope["defect_class"]:
            continue
        if not _skill_scope_matches(skill, scope):
            continue
        selected.append(_json_copy(skill))
    selected.sort(key=lambda item: str(item.get("id")))
    return selected


def _attention_point_for_skill(skill: dict[str, Any]) -> dict[str, Any]:
    return {
        "skill_id": skill.get("id"),
        "defect_class": skill.get("defect_class"),
        "precondition": skill.get("precondition"),
        "behavior_change": skill.get("behavior_change"),
    }


def gate_snapshot_sha256(snapshot: dict[str, Any]) -> str:
    """Return the canonical SHA-256 of a snapshot (excluding its own hash field)."""
    if not isinstance(snapshot, dict):
        raise EvolveError("snapshot is not an object")
    body = {
        key: value for key, value in snapshot.items() if key != "snapshot_sha256"
    }
    try:
        return _sha256_canonical(body)
    except (TypeError, ValueError) as exc:
        raise EvolveError("snapshot is not JSON-serializable") from exc


def build_gate_snapshot(
    ledger: dict[str, Any],
    *,
    defect_class: str,
    contract_sha256: str,
    binary_sha256: str,
    expires_at: str,
    created_at: str | None = None,
    snapshot_id: str | None = None,
    revoked: bool = False,
    revoked_at: str | None = None,
    revocation_reason: str | None = None,
    now: datetime | str | None = None,
) -> dict[str, Any]:
    """Build an immutable, hash-sealed snapshot from a gate-approved ledger.

    The ledger is deep-copied; the caller's ledger and snapshot are never
    mutated. Every active skill must already be proven gate-approved. The
    snapshot binds ledger revision, latest accepted gate revision, expiry,
    revocation lifecycle and defect/contract/binary fingerprint.
    """
    if not isinstance(revoked, bool):
        raise EvolveError("revoked must be a bool")
    approval = _ledger_gate_approval(ledger)
    defect = _normalize_scope_text(defect_class, "defect_class")
    contract = _normalize_scope_text(contract_sha256, "contract_sha256")
    binary = _normalize_scope_text(binary_sha256, "binary_sha256")
    _validate_active_skill_scopes(
        ledger, {"contract_sha256": contract, "binary_sha256": binary}
    )
    if created_at is None:
        raise EvolveError("snapshot created_at is required")
    created = _parse_utc_timestamp(created_at, "created_at")
    expires = _parse_utc_timestamp(expires_at, "expires_at")
    moment = _resolve_now(now)
    if created > moment:
        raise EvolveError("snapshot created_at is in the future")
    if expires <= created:
        raise EvolveError("snapshot expires_at must be after created_at")
    if snapshot_id is None:
        snapshot_id_value = (
            f"gate-r{approval['gate_revision']}-ledger-r{approval['ledger_revision']}"
        )
    else:
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            raise EvolveError("snapshot_id must be a non-empty string")
        snapshot_id_value = snapshot_id.strip()
    if revoked:
        if revoked_at is None:
            revoked_moment = _resolve_now(now)
        else:
            revoked_moment = _parse_utc_timestamp(revoked_at, "revoked_at")
        if revocation_reason is None:
            reason = "revoked"
        elif isinstance(revocation_reason, str) and revocation_reason.strip():
            reason = revocation_reason.strip()
        else:
            raise EvolveError("revocation_reason must be a non-empty string")
        revoked_at_value: str | None = _format_utc(revoked_moment)
    else:
        if revoked_at is not None or revocation_reason is not None:
            raise EvolveError("revocation fields require revoked=True")
        revoked_at_value = None
        reason = None
    snapshot: dict[str, Any] = {
        "schema_version": GATE_SNAPSHOT_SCHEMA_VERSION,
        "snapshot_id": snapshot_id_value,
        "gate_approved": True,
        "ledger": _json_copy(ledger),
        "ledger_revision": approval["ledger_revision"],
        "gate_revision": approval["gate_revision"],
        "defect_class": defect,
        "contract_sha256": contract,
        "binary_sha256": binary,
        "created_at": _format_utc(created),
        "expires_at": _format_utc(expires),
        "revoked": revoked,
        "revoked_at": revoked_at_value,
        "revocation_reason": reason,
    }
    snapshot["snapshot_sha256"] = gate_snapshot_sha256(snapshot)
    return snapshot


def validate_gate_snapshot(
    snapshot: dict[str, Any],
    *,
    expected_snapshot_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_gate_revision: int | None = None,
    now: datetime | str | None = None,
    defect_class: str | None = None,
    contract_sha256: str | None = None,
    binary_sha256: str | None = None,
    contract_fingerprint: str | None = None,
    binary_fingerprint: str | None = None,
    fingerprint: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate a gate-approved snapshot; fail closed on any mismatch/staleness.

    Checks schema/gate approval/revocation, exact snapshot SHA-256 (and the
    caller expected SHA), ledger revision consistency and staleness, latest
    accepted gate revision, fingerprint match, expiry against the supplied
    now, and that every active skill is gate-approved and never retired or
    resurrected. Returns a deep copy; the input is never mutated.
    """
    if not isinstance(snapshot, dict):
        raise EvolveError("snapshot is not an object")
    snapshot_schema = snapshot.get("schema_version")
    if isinstance(snapshot_schema, bool) or snapshot_schema != GATE_SNAPSHOT_SCHEMA_VERSION:
        raise EvolveError("snapshot schema_version must be 1")
    if snapshot.get("gate_approved") is not True:
        raise EvolveError("snapshot is not gate-approved")
    status = snapshot.get("status")
    if status is not None and status not in ("approved", "active"):
        raise EvolveError(f"snapshot status is not approved: {status!r}")
    revoked = snapshot.get("revoked")
    if not isinstance(revoked, bool):
        raise EvolveError("snapshot revoked flag must be a bool")
    if revoked:
        raise EvolveError("snapshot is revoked")
    if snapshot.get("revoked_at") is not None or snapshot.get("revocation_reason") not in (
        None,
        "",
    ):
        raise EvolveError("snapshot is revoked")
    claimed_sha = _normalize_sha256(snapshot.get("snapshot_sha256"), "snapshot_sha256")
    computed_sha = gate_snapshot_sha256(snapshot)
    if claimed_sha != computed_sha:
        raise EvolveError("snapshot SHA-256 mismatch")
    if expected_snapshot_sha256 is not None:
        expected_sha = _normalize_sha256(
            expected_snapshot_sha256, "expected_snapshot_sha256"
        )
        if expected_sha != computed_sha:
            raise EvolveError("snapshot SHA-256 does not match expected")
    approval = _ledger_gate_approval(snapshot.get("ledger"))
    ledger_revision = snapshot.get("ledger_revision")
    if isinstance(ledger_revision, bool) or not isinstance(ledger_revision, int):
        raise EvolveError("snapshot ledger_revision is invalid")
    if ledger_revision != approval["ledger_revision"]:
        raise EvolveError("snapshot ledger revision does not match its ledger")
    expected_ledger = _check_optional_revision(
        expected_ledger_revision, "expected_ledger_revision"
    )
    if expected_ledger is not None and ledger_revision != expected_ledger:
        raise EvolveError(
            f"stale snapshot: ledger revision {ledger_revision} != expected {expected_ledger}"
        )
    gate_revision = snapshot.get("gate_revision")
    if isinstance(gate_revision, bool) or not isinstance(gate_revision, int):
        raise EvolveError("snapshot gate_revision is invalid")
    if gate_revision != approval["gate_revision"]:
        raise EvolveError("snapshot gate revision does not match its gate history")
    expected_gate = _check_optional_revision(
        expected_gate_revision, "expected_gate_revision"
    )
    if expected_gate is not None and gate_revision != expected_gate:
        raise EvolveError(
            f"stale snapshot: gate revision {gate_revision} != expected {expected_gate}"
        )
    scope = _snapshot_scope(snapshot)
    _validate_active_skill_scopes(snapshot["ledger"], scope)
    context = _context_for_validation(
        defect_class=defect_class,
        contract_sha256=contract_sha256,
        binary_sha256=binary_sha256,
        contract_fingerprint=contract_fingerprint,
        binary_fingerprint=binary_fingerprint,
        fingerprint=fingerprint,
    )
    for name in _SCOPE_FIELDS:
        if name in context and context[name] != scope[name]:
            raise EvolveError(f"snapshot fingerprint mismatch: {name}")
    for key, value in snapshot.items():
        if key == "ledger":
            continue
        _scan_hidden_truth({key: value}, "snapshot")
    created_raw = snapshot.get("created_at")
    if created_raw is None:
        raise EvolveError("snapshot created_at is required")
    created_at = _parse_utc_timestamp(created_raw, "created_at")
    expires_raw = snapshot.get("expires_at")
    if expires_raw is None:
        raise EvolveError("snapshot expires_at is required")
    expires_at = _parse_utc_timestamp(expires_raw, "expires_at")
    if expires_at <= created_at:
        raise EvolveError("snapshot expires_at must be after created_at")
    moment = _resolve_now(now)
    if created_at > moment:
        raise EvolveError("snapshot created_at is in the future")
    if moment >= expires_at:
        raise EvolveError("snapshot is expired")
    snapshot_id = snapshot.get("snapshot_id")
    if snapshot_id is not None and (
        not isinstance(snapshot_id, str) or not snapshot_id.strip()
    ):
        raise EvolveError("snapshot_id must be a non-empty string")
    return _json_copy(snapshot)


def gate_approved_skills_for(
    snapshot: dict[str, Any],
    *,
    defect_class: str,
    contract_sha256: str,
    binary_sha256: str,
    expected_snapshot_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_gate_revision: int | None = None,
    now: datetime | str | None = None,
) -> list[dict[str, Any]]:
    """Return gate-approved active skills matching the exact fingerprint."""
    scope = {
        "defect_class": _normalize_scope_text(defect_class, "defect_class"),
        "contract_sha256": _normalize_scope_text(contract_sha256, "contract_sha256"),
        "binary_sha256": _normalize_scope_text(binary_sha256, "binary_sha256"),
    }
    validated = validate_gate_snapshot(
        snapshot,
        expected_snapshot_sha256=expected_snapshot_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_gate_revision=expected_gate_revision,
        now=now,
        defect_class=scope["defect_class"],
        contract_sha256=scope["contract_sha256"],
        binary_sha256=scope["binary_sha256"],
    )
    return _select_gate_skills(validated, scope)


def gated_attention_points_for(
    snapshot: dict[str, Any],
    *,
    defect_class: str,
    contract_sha256: str,
    binary_sha256: str,
    expected_snapshot_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_gate_revision: int | None = None,
    now: datetime | str | None = None,
    max_points: int | None = None,
    max_tokens: int | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return budgeted (injected, skipped) attention points from a snapshot."""
    skills = gate_approved_skills_for(
        snapshot,
        defect_class=defect_class,
        contract_sha256=contract_sha256,
        binary_sha256=binary_sha256,
        expected_snapshot_sha256=expected_snapshot_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_gate_revision=expected_gate_revision,
        now=now,
    )
    points = [_attention_point_for_skill(skill) for skill in skills]
    limit = (
        DEFAULT_MAX_ATTENTION_POINTS
        if max_points is None
        else _validate_budget_limit(max_points, "max_points")
    )
    token_limit = (
        DEFAULT_MAX_INJECTION_TOKENS
        if max_tokens is None
        else _validate_budget_limit(max_tokens, "max_tokens")
    )
    return _budget_attention_points(points, max_points=limit, max_tokens=token_limit)


def _normalize_skill_id_list(
    value: Any, name: str, *, allow_none: bool = False
) -> list[str] | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, list):
        raise EvolveError(f"{name} must be a list")
    if not all(isinstance(item, str) and item for item in value):
        raise EvolveError(f"{name} entries must be non-empty strings")
    return sorted(set(value))


def participation_record(
    injected_skill_ids: list[str],
    *,
    used_skill_ids: list[str] | None = None,
    plan_applied_skill_ids: list[str] | None = None,
    verified: bool | None = None,
) -> dict[str, Any]:
    """Build a participation record where unused skills are never success.

    Usage/applied ids must be subsets of the injected ids; a skill is counted
    as successful only when it was injected, actually used, applied to the
    plan and the independent verifier verified the candidate. Injected skills
    without use are explicitly listed in unused_skill_ids and success lists.
    """
    injected = _normalize_skill_id_list(injected_skill_ids, "injected_skill_ids")
    if injected is None:
        raise EvolveError("injected_skill_ids must be a list")
    used = _normalize_skill_id_list(used_skill_ids, "used_skill_ids", allow_none=True)
    used = [] if used is None else used
    applied = _normalize_skill_id_list(
        plan_applied_skill_ids, "plan_applied_skill_ids", allow_none=True
    )
    applied = [] if applied is None else applied
    if not set(used) <= set(injected):
        raise EvolveError("used skill ids are not a subset of injected skill ids")
    if not set(applied) <= set(used):
        raise EvolveError(
            "plan-applied skill ids are not a subset of used skill ids"
        )
    if verified is not None and not isinstance(verified, bool):
        raise EvolveError("verified must be a bool or None")
    unused = sorted(set(injected) - set(used))
    successful = sorted(applied) if verified is True else []
    return {
        "injected_skill_ids": injected,
        "used_skill_ids": used,
        "unused_skill_ids": unused,
        "plan_applied_skill_ids": applied,
        "verified": verified,
        "successful_skill_ids": successful,
        "counted_as_success": bool(successful),
    }


def build_injection_provenance(
    *,
    repair_job_id: str,
    gate_revision: int,
    ledger_revision: int,
    snapshot_sha256: str,
    prompt_sha256: str,
    injected_skill_ids: list[str],
    skipped_attention_points: list[dict[str, Any]] | None = None,
    fingerprint: dict[str, str] | None = None,
    snapshot_id: str | None = None,
    baseline_prompt_sha256: str | None = None,
    used_skill_ids: list[str] | None = None,
    plan_applied_skill_ids: list[str] | None = None,
    verified: bool | None = None,
    max_attention_points: int | None = None,
    max_injection_tokens: int | None = None,
    injected_token_estimate: int | None = None,
    arm: str = AB_EVOLVE_ARM,
) -> dict[str, Any]:
    """Build the job-provenance record for one gated prompt injection."""
    if not isinstance(repair_job_id, str) or not repair_job_id.strip():
        raise EvolveError("repair_job_id must be a non-empty string")
    if arm not in AB_ARMS:
        raise EvolveError(f"invalid A/B arm: {arm!r}")
    gate_rev = _check_optional_revision(gate_revision, "gate_revision")
    ledger_rev = _check_optional_revision(ledger_revision, "ledger_revision")
    if gate_rev is None or ledger_rev is None:
        raise EvolveError("gate_revision and ledger_revision are required")
    snapshot_sha = _normalize_sha256(snapshot_sha256, "snapshot_sha256")
    prompt_sha = _normalize_sha256(prompt_sha256, "prompt_sha256")
    baseline_sha = (
        _normalize_sha256(baseline_prompt_sha256, "baseline_prompt_sha256")
        if baseline_prompt_sha256 is not None
        else None
    )
    injected = _normalize_skill_id_list(injected_skill_ids, "injected_skill_ids")
    if injected is None:
        raise EvolveError("injected_skill_ids must be a list")
    if skipped_attention_points is None:
        skipped: list[dict[str, Any]] = []
    else:
        if not isinstance(skipped_attention_points, list):
            raise EvolveError("skipped_attention_points must be a list")
        skipped = [_json_copy(item) for item in skipped_attention_points]
        if not all(isinstance(item, dict) for item in skipped):
            raise EvolveError("skipped attention points must be objects")
    fingerprint_copy: dict[str, str] | None = None
    if fingerprint is not None:
        if not isinstance(fingerprint, dict):
            raise EvolveError("fingerprint must be an object")
        fingerprint_scope = _mapping_scope(fingerprint, "fingerprint")
        missing = [name for name in _SCOPE_FIELDS if name not in fingerprint_scope]
        if missing:
            raise EvolveError(
                "provenance fingerprint is missing field(s): " + ", ".join(missing)
            )
        fingerprint_copy = {name: fingerprint_scope[name] for name in _SCOPE_FIELDS}
    if snapshot_id is not None and (
        not isinstance(snapshot_id, str) or not snapshot_id.strip()
    ):
        raise EvolveError("snapshot_id must be a non-empty string")
    max_points = _check_optional_revision(max_attention_points, "max_attention_points")
    max_tokens = _check_optional_revision(
        max_injection_tokens, "max_injection_tokens"
    )
    used_tokens = _check_optional_revision(
        injected_token_estimate, "injected_token_estimate"
    )
    participation = participation_record(
        injected,
        used_skill_ids=used_skill_ids,
        plan_applied_skill_ids=plan_applied_skill_ids,
        verified=verified,
    )
    return {
        "schema_version": INJECTION_PROVENANCE_SCHEMA_VERSION,
        "mode": "gated_snapshot_experimental",
        "enabled": True,
        "experimental": True,
        "arm": arm,
        "repair_job_id": repair_job_id.strip(),
        "gate_revision": gate_rev,
        "ledger_revision": ledger_rev,
        "snapshot_id": snapshot_id.strip() if isinstance(snapshot_id, str) else None,
        "snapshot_sha256": snapshot_sha,
        "fingerprint": fingerprint_copy,
        "skill_ids": list(injected),
        "injected_skill_ids": list(injected),
        "skipped_attention_points": skipped,
        "injection_applied": bool(injected),
        "prompt_sha256": prompt_sha,
        "baseline_prompt_sha256": baseline_sha,
        "participation": participation,
        "budget": {
            "max_attention_points": max_points,
            "max_injection_tokens": max_tokens,
            "used_attention_points": len(injected),
            "used_tokens": used_tokens,
        },
        "outcome": {
            "execution": None,
            "verdict": None,
            "cost": None,
        },
    }


def budget_attention_points(
    points: list[dict[str, Any]],
    *,
    max_points: int | None = None,
    max_tokens: int | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Apply hard count/token budgets to caller-supplied attention points.

    max_points=None uses DEFAULT_MAX_ATTENTION_POINTS; max_tokens=None leaves
    the caller's points without a token cap (snapshot injection defaults to
    DEFAULT_MAX_INJECTION_TOKENS). Every routed point is either injected or
    returned as a skipped row with a reason; point text is never truncated.
    """
    if not isinstance(points, list) or not all(
        isinstance(point, dict) for point in points
    ):
        raise EvolveError("attention points must be a list of objects")
    limit = (
        DEFAULT_MAX_ATTENTION_POINTS
        if max_points is None
        else _validate_budget_limit(max_points, "max_points")
    )
    token_limit = (
        None
        if max_tokens is None
        else _validate_budget_limit(max_tokens, "max_tokens")
    )
    return _budget_attention_points(
        points, max_points=limit, max_tokens=token_limit
    )


def _call_prompt_builder(
    prompt_builder: Any,
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
    *,
    attention_points: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Call the caller-injected public prompt builder without importing it."""
    if not callable(prompt_builder):
        raise EvolveError("prompt_builder must be callable")
    if attention_points:
        prompt = prompt_builder(
            finding, view, cases, localisation, attention_points=attention_points
        )
    else:
        prompt = prompt_builder(finding, view, cases, localisation)
    if not isinstance(prompt, dict):
        raise EvolveError("prompt_builder must return a prompt object")
    _normalize_sha256(prompt.get("prompt_sha256"), "prompt.prompt_sha256")
    return prompt


def assemble_gated_expert_prompt(
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
    *,
    prompt_builder: Any,
    enabled: bool = False,
    experimental: bool = False,
    snapshot: dict[str, Any] | None = None,
    repair_job_id: str | None = None,
    now: datetime | str | None = None,
    expected_snapshot_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_gate_revision: int | None = None,
    contract_sha256: str | None = None,
    binary_sha256: str | None = None,
    contract_fingerprint: str | None = None,
    binary_fingerprint: str | None = None,
    fingerprint: dict[str, Any] | None = None,
    max_attention_points: int | None = None,
    max_injection_tokens: int | None = None,
    ab_arm: str | None = None,
) -> dict[str, Any]:
    """Assemble a prompt with gate-approved snapshot skills via injected builder.

    The prompt_builder is required and must accept
    (finding, view, cases, localisation) plus optional attention_points=...
    and return a prompt object with prompt_sha256. With default enabled=False
    (or ab_arm="baseline") the builder is called without attention points and
    the result is byte-identical to current main, with no provenance added.

    Snapshot injection requires enabled=True AND experimental=True (or the
    explicit ab_arm="evolve" A/B arm), a valid gate-approved snapshot, a
    matching defect/contract/binary fingerprint and a non-empty repair_job_id.
    The prompt and the returned evolve_injection_provenance are produced only
    after every validation and budget check passes.
    """
    if not callable(prompt_builder):
        raise EvolveError("prompt_builder must be callable")
    if ab_arm is not None:
        if not isinstance(ab_arm, str) or ab_arm not in AB_ARMS:
            raise EvolveError(f"invalid A/B arm: {ab_arm!r}")
        if ab_arm == AB_BASELINE_ARM:
            return _call_prompt_builder(
                prompt_builder, finding, view, cases, localisation
            )
        if experimental is not True:
            raise EvolveError(
                "explicit experimental=True flag required for evolve arm"
            )
        if snapshot is None:
            raise EvolveError("evolve arm requires a gate-approved snapshot")
        if not isinstance(snapshot, dict):
            raise EvolveError("snapshot is not an object")
    elif snapshot is not None:
        if not isinstance(enabled, bool):
            raise EvolveError("enabled must be a bool")
        if enabled is False:
            return _call_prompt_builder(
                prompt_builder, finding, view, cases, localisation
            )
        if experimental is not True:
            raise EvolveError(
                "explicit experimental=True flag required for snapshot injection"
            )
        if not isinstance(snapshot, dict):
            raise EvolveError("snapshot is not an object")
    else:
        if not isinstance(enabled, bool):
            raise EvolveError("enabled must be a bool")
        if enabled is False:
            return _call_prompt_builder(
                prompt_builder, finding, view, cases, localisation
            )
        raise EvolveError(
            "snapshot injection requires a gate-approved snapshot"
        )
    assert snapshot is not None
    if repair_job_id is None or (
        not isinstance(repair_job_id, str) or not repair_job_id.strip()
    ):
        raise EvolveError(
            "repair_job_id is required for snapshot injection provenance"
        )
    resolved = _resolve_injection_fingerprint(
        finding,
        view,
        contract_sha256=contract_sha256,
        binary_sha256=binary_sha256,
        contract_fingerprint=contract_fingerprint,
        binary_fingerprint=binary_fingerprint,
        fingerprint=fingerprint,
    )
    validated = validate_gate_snapshot(
        snapshot,
        expected_snapshot_sha256=expected_snapshot_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_gate_revision=expected_gate_revision,
        now=now,
        defect_class=resolved["defect_class"],
        contract_sha256=resolved["contract_sha256"],
        binary_sha256=resolved["binary_sha256"],
    )
    skills = _select_gate_skills(validated, resolved)
    baseline_prompt = _call_prompt_builder(
        prompt_builder, finding, view, cases, localisation
    )
    points = [_attention_point_for_skill(skill) for skill in skills]
    limit = (
        DEFAULT_MAX_ATTENTION_POINTS
        if max_attention_points is None
        else _validate_budget_limit(max_attention_points, "max_points")
    )
    token_limit = (
        DEFAULT_MAX_INJECTION_TOKENS
        if max_injection_tokens is None
        else _validate_budget_limit(max_injection_tokens, "max_injection_tokens")
    )
    injected, skipped = _budget_attention_points(
        points, max_points=limit, max_tokens=token_limit
    )
    if injected:
        prompt = _call_prompt_builder(
            prompt_builder,
            finding,
            view,
            cases,
            localisation,
            attention_points=injected,
        )
    else:
        prompt = dict(baseline_prompt)
    if skipped:
        prompt["evolve_skipped_attention_points"] = skipped
    injected_ids = [str(point.get("skill_id")) for point in injected]
    provenance = build_injection_provenance(
        repair_job_id=repair_job_id,
        gate_revision=validated["gate_revision"],
        ledger_revision=validated["ledger_revision"],
        snapshot_sha256=validated["snapshot_sha256"],
        prompt_sha256=prompt["prompt_sha256"],
        injected_skill_ids=injected_ids,
        skipped_attention_points=skipped,
        fingerprint=resolved,
        snapshot_id=validated.get("snapshot_id"),
        baseline_prompt_sha256=baseline_prompt["prompt_sha256"],
        max_attention_points=limit,
        max_injection_tokens=token_limit,
        injected_token_estimate=sum(
            attention_point_token_cost(point) for point in injected
        ),
        arm=ab_arm or AB_EVOLVE_ARM,
    )
    prompt["evolve_injection_provenance"] = provenance
    return prompt


def assemble_ab_gated_expert_prompt(
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
    *,
    prompt_builder: Any,
    arm: str = AB_BASELINE_ARM,
    experimental: bool = False,
    enabled: bool | None = None,
    snapshot: dict[str, Any] | None = None,
    repair_job_id: str | None = None,
    now: datetime | str | None = None,
    expected_snapshot_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_gate_revision: int | None = None,
    contract_sha256: str | None = None,
    binary_sha256: str | None = None,
    contract_fingerprint: str | None = None,
    binary_fingerprint: str | None = None,
    fingerprint: dict[str, Any] | None = None,
    max_attention_points: int | None = None,
    max_injection_tokens: int | None = None,
) -> dict[str, Any]:
    """A/B prompt assembly: baseline is always available and never skipped.

    arm defaults to "baseline", which calls prompt_builder without attention
    points and returns the baseline prompt byte-identically even when
    snapshot/experimental arguments are supplied. The "evolve" arm is never
    auto-enabled: it requires explicit experimental=True, a valid gate-approved
    snapshot, a repair_job_id and an explicit non-False enabled argument.
    The caller/controller must run the baseline arm; this helper only
    guarantees the baseline path cannot be removed or bypassed by evolve
    configuration.
    """
    if not callable(prompt_builder):
        raise EvolveError("prompt_builder must be callable")
    if not isinstance(arm, str) or arm not in AB_ARMS:
        raise EvolveError(f"invalid A/B arm: {arm!r}")
    if arm == AB_BASELINE_ARM:
        return _call_prompt_builder(
            prompt_builder, finding, view, cases, localisation
        )
    if experimental is not True:
        raise EvolveError("explicit experimental=True flag required for evolve arm")
    if snapshot is None:
        raise EvolveError("evolve arm requires a gate-approved snapshot")
    if enabled is False:
        raise EvolveError("evolve arm conflicts with enabled=False")
    if enabled is not None and not isinstance(enabled, bool):
        raise EvolveError("enabled must be a bool or None")
    return assemble_gated_expert_prompt(
        finding,
        view,
        cases,
        localisation,
        prompt_builder=prompt_builder,
        enabled=True,
        experimental=True,
        snapshot=snapshot,
        repair_job_id=repair_job_id,
        now=now,
        expected_snapshot_sha256=expected_snapshot_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_gate_revision=expected_gate_revision,
        contract_sha256=contract_sha256,
        binary_sha256=binary_sha256,
        contract_fingerprint=contract_fingerprint,
        binary_fingerprint=binary_fingerprint,
        fingerprint=fingerprint,
        max_attention_points=max_attention_points,
        max_injection_tokens=max_injection_tokens,
        ab_arm=AB_EVOLVE_ARM,
    )


def mandatory_results_from_verdict(
    verdict: dict[str, Any],
    *,
    mandatory: list[dict[str, Any]] | None = None,
    required_ids: list[str] | None = None,
) -> dict[str, bool]:
    """Map independent-verifier fail-to-pass probe rows to gate results.

    Only a provenance-checked independent case-oracle verdict is accepted:
    schema_version 1, evidence_schema "case-evidence-v1", criteria_source
    "cases-only", and a result_sha256 matching the canonical verdict content.
    Model self-reports, reduced/handwritten verdicts and tampered results raise
    EvolveError; they are never treated as verifier evidence.

    A required mandatory id is True only when the verifier produced exactly one
    matching probe row with fail_to_pass=True, status="pass", all checks passed
    and no timeout. Missing/not-run/unmapped rows, timed-out rows and duplicate
    rows are all False. When mandatory/required_ids are given, every required
    id appears in the result with False by default; without them the legacy
    mapping covers the verifier's probe rows (duplicates -> False).
    """
    if not isinstance(verdict, dict):
        raise EvolveError("verdict is not an object")
    verdict_schema = verdict.get("schema_version")
    if isinstance(verdict_schema, bool) or verdict_schema != 1:
        raise EvolveError("verdict is not an independent verifier verdict")
    if verdict.get("evidence_schema") != "case-evidence-v1":
        raise EvolveError("verdict is not an independent verifier verdict")
    if verdict.get("criteria_source") != "cases-only":
        raise EvolveError("verdict is not an independent verifier verdict")
    if verdict.get("verdict") not in ("verified", "rejected", "unverified"):
        raise EvolveError("verdict has no verifier verdict value")
    cases = verdict.get("cases")
    if not isinstance(cases, list):
        raise EvolveError("verdict has no cases list")
    claimed_sha = _normalize_sha256(verdict.get("result_sha256"), "verdict.result_sha256")
    body = {key: value for key, value in verdict.items() if key != "result_sha256"}
    if claimed_sha != _sha256_canonical(body):
        raise EvolveError("verdict result_sha256 does not match its content")
    required: set[str] | None = None
    if required_ids is not None:
        required_list = _normalize_skill_id_list(required_ids, "required_ids")
        required = set(required_list or [])
    if mandatory is not None:
        if not isinstance(mandatory, list):
            raise EvolveError("mandatory is not a list")
        for case in mandatory:
            if not isinstance(case, dict):
                raise EvolveError("mandatory case is not an object")
            case_id = case.get("id")
            if not isinstance(case_id, str) or not case_id:
                raise EvolveError("mandatory case has no id")
            if required is None:
                required = set()
            required.add(case_id)
    observed: dict[str, list[dict[str, Any]]] = {}
    for row in cases:
        if not isinstance(row, dict):
            continue
        if row.get("probe") is not True or row.get("fail_to_pass") is not True:
            continue
        row_id = row.get("id")
        if not isinstance(row_id, str) or not row_id:
            continue
        observed.setdefault(row_id, []).append(row)

    def _row_passed(row: dict[str, Any]) -> bool:
        if row.get("timed_out") is True:
            return False
        if row.get("status") != "pass":
            return False
        checks = row.get("checks")
        if checks is not None:
            if not isinstance(checks, list) or not checks:
                return False
            if not all(
                isinstance(check, dict) and check.get("passed") is True
                for check in checks
            ):
                return False
        return True

    if required is None:
        return {
            row_id: bool(len(rows) == 1 and _row_passed(rows[0]))
            for row_id, rows in sorted(observed.items())
        }
    results: dict[str, bool] = {row_id: False for row_id in sorted(required)}
    for row_id in results:
        rows = observed.get(row_id, [])
        if len(rows) == 1 and _row_passed(rows[0]):
            results[row_id] = True
    return results
