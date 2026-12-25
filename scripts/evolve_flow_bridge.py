#!/usr/bin/env python3
"""SE-02/03/00 flow bridge adapters (module: infra; pure JSON dict transforms).

Read-only, in-memory adapters between the open SE-00, SE-02 and SE-03 PR
schemas. This module does NOT import any unmerged branch module (the matching
schema validation/mapping is implemented locally) and does NOT call providers,
guest/verifier, gate/ledger writers or repair paths. It performs no live run
and makes no acceptance/approval claim.

Adapters:
A. fit_view_to_failure_record_set(...): fit-only EvolutionFitCorpusViewV1 +
   real verifier failure kinds + binary facts + repair attempt metadata +
   provider cost budget -> SE-02 FailureRecordSetV1/FailureRecordV1.
   Family/license/provenance/fit-only metadata is stripped; hidden/validation/
   sealed/holdout/forbidden keys are rejected; failed cases need real facts,
   failure kind, attempt metadata and budget (no fabrication; non-failed fit
   cases are not emitted).
B. bridge_skill_hypothesis_proposal(...): SE-02 SkillHypothesisProposalV1 /
   SkillHypothesisV1 output -> SE-03 loop proposal schema (schema_version=1,
   hypotheses with id/defect_class/precondition/behavior_change/evidence),
   mapping evidence_ids -> evidence and moving extra fields/provenance into a
   provenance sidecar. The SE-02 source proposal hash/id is verified and
   preserved; forbidden patch/verdict/oracle keys/content are rejected.
C. loop_result_to_se01_handoff(...): optional handoff helper for #484 SE-03
   loop result/critic record validation to an SE-01 metadata document. This is
   a handoff only: #489 SE-01 live orchestration still requires its six gate
   manifests + independent verifier evidence and remains the sole ledger
   writer; this helper does not make SE-01 accept a loop result directly.

All functions accept/return plain JSON-compatible dicts and are deterministic.
Stable failures raise FlowBridgeError with a code; no mutation of inputs.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

FIT_VIEW_SCHEMA_VERSION = "EvolutionFitCorpusViewV1"
FAILURE_RECORD_SET_SCHEMA_VERSION = "FailureRecordSetV1"
FAILURE_RECORD_SCHEMA_VERSION = "FailureRecordV1"
SKILL_PROPOSAL_SCHEMA_VERSION = "SkillHypothesisProposalV1"
SKILL_HYPOTHESIS_SCHEMA_VERSION = "SkillHypothesisV1"
LOOP_BRIDGE_SCHEMA_VERSION = "EvolveFlowLoopBridgeV1"
SIDECAR_SCHEMA_VERSION = "SkillHypothesisProvenanceSidecarV1"
SE01_HANDOFF_SCHEMA_VERSION = "EvolveLoopSE01HandoffV1"
ARM_LLM = "llm_proposer"
LOOP_PROPOSAL_SCHEMA_VERSION = 1

FIT_VIEW_KEYS = frozenset(
    {
        "schema_version",
        "split",
        "corpus_id",
        "manifest_sha256",
        "protocol_sha256",
        "case_count",
        "cases",
    }
)
FIT_CASE_KEYS = frozenset(
    {
        "case_id",
        "binary_family_id",
        "binary_sha256",
        "defect_class",
        "license",
        "contract_sha256",
        "input_sha256",
        "provenance",
        "prepared",
        "supported",
        "unsupported_reason",
        "oracle_version",
    }
)
FIT_CASE_REQUIRED = frozenset({"case_id", "binary_sha256", "contract_sha256", "defect_class"})
FIT_CASE_PROVENANCE_KEYS = frozenset({"source_kind", "source_ref", "source_sha256"})
SHA256_PATTERN = re.compile("^[0-9a-f]{64}$")
CASE_ID_PATTERN = re.compile("^[A-Za-z0-9][A-Za-z0-9._-]*$")
CORPUS_ID_PATTERN = re.compile("^[A-Za-z0-9][A-Za-z0-9._-]*$")
SAFE_LABEL_PATTERN = re.compile("^[A-Za-z0-9][A-Za-z0-9._:/ -]*$")
MODEL_PATTERN = re.compile("^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
PROVIDER_PATTERN = re.compile("^[A-Za-z0-9][A-Za-z0-9._-]*$")
HYPOTHESIS_ID_PATTERN = re.compile("^[A-Za-z0-9][A-Za-z0-9._-]*$")
PROPOSAL_ID_PATTERN = re.compile("^propose-[0-9a-f]{16}$")
LOOP_PROPOSAL_ID_PATTERN = re.compile("^[A-Za-z0-9][A-Za-z0-9._:-]*$")
MAX_TOKENS_LIMIT = 65536
MAX_BUDGET_TIMEOUT = 600.0
NON_FAILURE_KINDS = frozenset({"verified", "pass", "passed", "success", "ok", "accepted"})
FORBIDDEN_ID_MARKERS = ("holdout", "sealed", "hidden", "validation", "oracle", "final_test")
A_FORBIDDEN_KEY_TOKENS = (
    "holdout",
    "sealed",
    "hidden",
    "validation",
    "oracle",
    "expected_candidate",
    "expected_original",
    "gold",
    "answer_key",
    "test_mutation",
    "patch_bytes",
    "patch_content",
    "raw_patch",
    "byte_patch",
    "shell",
    "command",
    "verdict",
    "arbitrary_import",
    "import_code",
)
B_FORBIDDEN_KEY_TOKENS = (
    "patch",
    "shell",
    "command",
    "verdict",
    "oracle",
    "expected_candidate",
    "expected_original",
    "hidden",
    "validation",
    "sealed",
    "holdout",
    "test_mutation",
    "import",
    "eval",
    "exec",
    "answer_key",
    "gold",
)
C_FORBIDDEN_KEY_TOKENS = (
    "patch",
    "shell",
    "command",
    "oracle",
    "expected_candidate",
    "expected_original",
    "test_mutation",
    "import",
    "eval",
    "exec",
    "answer_key",
    "gold",
)
C_ALLOWED_KEYS = frozenset({"sealed_visible"})
FORBIDDEN_TEXT_PATTERNS = (
    re.compile("(?i)os[.]system"),
    re.compile("(?i)subprocess[.]"),
    re.compile("(?i)__import__"),
    re.compile("(?i)eval[ (]"),
    re.compile("(?i)exec[ (]"),
    re.compile("(?i)rm[ ]+-rf"),
    re.compile("(?i)/bin/(?:sh|bash)"),
    re.compile("(?i)(?:curl|wget)[ ]+https?://"),
    re.compile("(?i)import[ ]+[A-Za-z_][A-Za-z0-9_.]*"),
    re.compile("(?i)patch[_ ]?bytes"),
    re.compile("(?i)byte[_ ]?patch"),
    re.compile("(?i)shell[_ ]?command"),
    re.compile("(?i)verdict[ ]*[:=]"),
    re.compile("(?i)oracle[_ ]?override"),
    re.compile("(?i)hidden[_ ]?expected"),
    re.compile("(?i)test[_ ]?mutation"),
    re.compile("(?i)expected_candidate"),
)
STRIP_KEYS = frozenset({"binary_family_id", "family_id", "license", "licenses", "license_id"})


class FlowBridgeError(ValueError):
    """Fail-closed bridge error with a stable machine-readable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_json(value: Any) -> str:
    return _sha256_text(_canonical_json(value))


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_PATTERN.fullmatch(value))


def _is_safe_label(value: Any, *, max_length: int = 128) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= max_length
        and bool(SAFE_LABEL_PATTERN.fullmatch(value))
    )


def _contains_forbidden_marker(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in FORBIDDEN_ID_MARKERS)


def _require_mapping(value: Any, code: str, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise FlowBridgeError(code, label + " must be an object")
    return value


def _require_exact_keys(
    value: Mapping[str, Any],
    allowed: frozenset[str],
    required: frozenset[str],
    code: str,
    label: str,
) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise FlowBridgeError(code, label + " has unexpected keys: " + ", ".join(map(str, unknown)))
    missing = sorted(required - set(value))
    if missing:
        raise FlowBridgeError(code, label + " is missing keys: " + ", ".join(missing))


def _scan_forbidden_keys(
    value: Any,
    tokens: tuple[str, ...],
    path: str = "$",
    *,
    forbidden_code: str = "forbidden_key",
    allowed_keys: frozenset[str] = frozenset(),
) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_text = str(key)
            if key_text in allowed_keys:
                continue
            lowered = key_text.lower()
            for token in tokens:
                if token in lowered:
                    raise FlowBridgeError(
                        forbidden_code, f"{path}.{key_text} uses forbidden key token {token}"
                    )
            _scan_forbidden_keys(
                item,
                tokens,
                f"{path}.{key_text}",
                forbidden_code=forbidden_code,
                allowed_keys=allowed_keys,
            )
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _scan_forbidden_keys(
                item,
                tokens,
                f"{path}[{index}]",
                forbidden_code=forbidden_code,
                allowed_keys=allowed_keys,
            )


def _scan_forbidden_text(value: Any, path: str = "$") -> None:
    if isinstance(value, str):
        for pattern in FORBIDDEN_TEXT_PATTERNS:
            if pattern.search(value):
                raise FlowBridgeError(
                    "forbidden_content",
                    f"{path} contains forbidden content pattern {pattern.pattern}",
                )
    elif isinstance(value, Mapping):
        for key, item in value.items():
            _scan_forbidden_text(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _scan_forbidden_text(item, f"{path}[{index}]")


def _sanitize_json_value(
    value: Any,
    *,
    path: str,
    depth: int = 0,
    code: str = "invalid_facts",
) -> Any:
    if depth > 6:
        raise FlowBridgeError(code, path + " nesting too deep")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        if len(value) > 512:
            raise FlowBridgeError(code, path + " string too long")
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise FlowBridgeError(code, path + " non-finite number")
        return value
    if isinstance(value, list):
        if len(value) > 64:
            raise FlowBridgeError(code, path + " list too long")
        return [
            _sanitize_json_value(item, path=f"{path}[{i}]", depth=depth + 1, code=code)
            for i, item in enumerate(value)
        ]
    if isinstance(value, Mapping):
        if len(value) > 64:
            raise FlowBridgeError(code, path + " object too large")
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                raise FlowBridgeError(code, path + " keys must be non-empty strings")
            lowered = key.lower()
            if any(strip in lowered for strip in ("family", "license")):
                continue
            out[key] = _sanitize_json_value(item, path=f"{path}.{key}", depth=depth + 1, code=code)
        return out
    raise FlowBridgeError(code, path + " unsupported value type")


# ---------------------------------------------------------------------------
# A. SE-00 fit view + real failure evidence -> SE-02 FailureRecordSetV1
# ---------------------------------------------------------------------------


def _validate_fit_case(case: Any, index: int) -> dict[str, Any]:
    label = f"fit_view.cases[{index}]"
    mapping = _require_mapping(case, "invalid_fit_view", label)
    _scan_forbidden_keys(
        mapping,
        A_FORBIDDEN_KEY_TOKENS,
        label,
        forbidden_code="hidden_key",
        allowed_keys=frozenset({"oracle_version"}),
    )
    _require_exact_keys(mapping, FIT_CASE_KEYS, FIT_CASE_REQUIRED, "invalid_fit_case", label)
    case_id = mapping.get("case_id")
    if not isinstance(case_id, str) or not CASE_ID_PATTERN.fullmatch(case_id):
        raise FlowBridgeError("invalid_case_id", f"{label}.case_id is invalid")
    if _contains_forbidden_marker(case_id):
        raise FlowBridgeError(
            "hidden_key", f"{label}.case_id contains a hidden/validation/sealed marker"
        )
    for field in ("binary_sha256", "contract_sha256"):
        if not _is_sha256(mapping.get(field)):
            raise FlowBridgeError("bad_" + field, f"{label}.{field} must be 64 lowercase hex")
    defect_class = mapping.get("defect_class")
    if not _is_safe_label(defect_class) or _contains_forbidden_marker(defect_class):
        raise FlowBridgeError("invalid_defect_class", f"{label}.defect_class is invalid")
    if "input_sha256" in mapping and not _is_sha256(mapping["input_sha256"]):
        raise FlowBridgeError("bad_input_sha256", f"{label}.input_sha256 must be 64 lowercase hex")
    if "binary_family_id" in mapping and (
        not isinstance(mapping["binary_family_id"], str) or not mapping["binary_family_id"]
    ):
        raise FlowBridgeError(
            "invalid_fit_case", f"{label}.binary_family_id must be a non-empty string"
        )
    if "license" in mapping and (not isinstance(mapping["license"], str) or not mapping["license"]):
        raise FlowBridgeError("invalid_fit_case", f"{label}.license must be a non-empty string")
    for field in ("prepared", "supported"):
        if field in mapping and not isinstance(mapping[field], bool):
            raise FlowBridgeError("invalid_fit_case", f"{label}.{field} must be boolean")
    if "unsupported_reason" in mapping and not (
        mapping["unsupported_reason"] is None or isinstance(mapping["unsupported_reason"], str)
    ):
        raise FlowBridgeError(
            "invalid_fit_case", f"{label}.unsupported_reason must be string or null"
        )
    if "oracle_version" in mapping and not isinstance(mapping["oracle_version"], str):
        raise FlowBridgeError("invalid_fit_case", f"{label}.oracle_version must be a string")
    if "provenance" in mapping:
        provenance = mapping["provenance"]
        if not isinstance(provenance, Mapping):
            raise FlowBridgeError("invalid_provenance", f"{label}.provenance must be an object")
        _require_exact_keys(
            provenance,
            FIT_CASE_PROVENANCE_KEYS,
            FIT_CASE_PROVENANCE_KEYS,
            "invalid_provenance",
            f"{label}.provenance",
        )
        for field in ("source_kind", "source_ref"):
            if not isinstance(provenance.get(field), str) or not provenance.get(field):
                raise FlowBridgeError(
                    "invalid_provenance", f"{label}.provenance.{field} must be a non-empty string"
                )
        if not _is_sha256(provenance.get("source_sha256")):
            raise FlowBridgeError(
                "invalid_provenance", f"{label}.provenance.source_sha256 must be 64 lowercase hex"
            )
    return {
        "case_id": case_id,
        "binary_sha256": mapping["binary_sha256"],
        "contract_sha256": mapping["contract_sha256"],
        "defect_class": defect_class,
        "prepared": mapping.get("prepared", True),
        "supported": mapping.get("supported", True),
    }


def _validate_fit_view(fit_view: Any) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    mapping = _require_mapping(fit_view, "invalid_fit_view", "fit_view")
    _scan_forbidden_keys(
        mapping,
        A_FORBIDDEN_KEY_TOKENS,
        "fit_view",
        forbidden_code="hidden_key",
        allowed_keys=frozenset({"oracle_version"}),
    )
    _require_exact_keys(
        mapping,
        FIT_VIEW_KEYS,
        frozenset({"schema_version", "split", "corpus_id", "cases"}),
        "invalid_fit_view",
        "fit_view",
    )
    if mapping.get("schema_version") != FIT_VIEW_SCHEMA_VERSION:
        raise FlowBridgeError(
            "invalid_fit_view", "fit_view.schema_version must be " + FIT_VIEW_SCHEMA_VERSION
        )
    if mapping.get("split") != "fit":
        raise FlowBridgeError("non_fit_split", "fit_view.split must be fit")
    corpus_id = mapping.get("corpus_id")
    if not isinstance(corpus_id, str) or not CORPUS_ID_PATTERN.fullmatch(corpus_id):
        raise FlowBridgeError(
            "invalid_corpus_id",
            "fit_view.corpus_id must be a non-empty slug compatible with FailureRecordSetV1",
        )
    for field in ("manifest_sha256", "protocol_sha256"):
        if field in mapping and not _is_sha256(mapping[field]):
            raise FlowBridgeError("invalid_fit_view", f"fit_view.{field} must be 64 lowercase hex")
    cases = mapping.get("cases")
    if not isinstance(cases, list) or not cases:
        raise FlowBridgeError("invalid_fit_view", "fit_view.cases must be a non-empty list")
    if "case_count" in mapping and (
        not _is_int(mapping["case_count"]) or mapping["case_count"] != len(cases)
    ):
        raise FlowBridgeError("invalid_fit_view", "fit_view.case_count must equal len(cases)")
    by_id: dict[str, dict[str, Any]] = {}
    for index, case in enumerate(cases):
        clean = _validate_fit_case(case, index)
        if clean["case_id"] in by_id:
            raise FlowBridgeError("duplicate_case_id", "duplicate fit case_id " + clean["case_id"])
        by_id[clean["case_id"]] = clean
    return by_id, {"corpus_id": corpus_id}


def _validate_budget(budget: Any) -> dict[str, Any]:
    mapping = _require_mapping(budget, "invalid_budget", "provider_cost_budget")
    allowed = frozenset({"max_tokens", "max_attempts", "timeout_seconds"})
    _require_exact_keys(
        mapping, allowed, frozenset({"max_tokens"}), "invalid_budget", "provider_cost_budget"
    )
    max_tokens = mapping.get("max_tokens")
    if not _is_int(max_tokens) or not (1 <= max_tokens <= MAX_TOKENS_LIMIT):
        raise FlowBridgeError("invalid_budget", "provider_cost_budget.max_tokens must be 1..65536")
    if "max_attempts" in mapping and mapping["max_attempts"] != 1:
        raise FlowBridgeError("invalid_budget", "provider_cost_budget.max_attempts must be 1")
    if "timeout_seconds" in mapping:
        timeout = mapping["timeout_seconds"]
        if not _is_number(timeout) or not (0.1 <= float(timeout) <= MAX_BUDGET_TIMEOUT):
            raise FlowBridgeError(
                "invalid_budget", "provider_cost_budget.timeout_seconds must be 0.1..600"
            )
    out: dict[str, Any] = {"max_tokens": max_tokens}
    if "max_attempts" in mapping:
        out["max_attempts"] = 1
    if "timeout_seconds" in mapping:
        out["timeout_seconds"] = float(mapping["timeout_seconds"])
    return out


def _sanitize_case_metadata(
    value: Any, *, path: str, fit_by_id: dict[str, dict[str, Any]], case_id: str, empty_code: str
) -> dict[str, Any]:
    mapping = _require_mapping(value, empty_code, path)
    _scan_forbidden_keys(mapping, A_FORBIDDEN_KEY_TOKENS, path, forbidden_code="hidden_key")
    cleaned = _sanitize_json_value(mapping, path=path, code=empty_code)
    if not isinstance(cleaned, dict):
        raise FlowBridgeError(empty_code, path + " must be an object")
    case = fit_by_id[case_id]
    for field, expected in (
        ("binary_sha256", case["binary_sha256"]),
        ("contract_sha256", case["contract_sha256"]),
        ("case_id", case_id),
    ):
        if field in cleaned and cleaned[field] != expected:
            raise FlowBridgeError(
                "metadata_binding_mismatch", f"{path}.{field} does not match fit case"
            )
    return cleaned


def fit_view_to_failure_record_set(
    fit_view: Any,
    *,
    verifier_failures: Any,
    binary_facts: Any,
    repair_attempt_metadata: Any,
    provider_cost_budget: Any,
) -> dict[str, Any]:
    """Build strict SE-02 FailureRecordSetV1 from a fit-only SE-00 view.

    Only fit cases with a real recorded verifier failure are emitted. For each
    failed case, binary facts (non-empty), repair attempt metadata, failure
    kind and budget must be supplied; missing data raises (no fabrication).
    Non-failed fit cases are not emitted. Family/license fields are stripped;
    hidden/validation/sealed/holdout keys are rejected. Output is deterministic
    (records sorted by case_id) and conforms to SE-02 FailureRecordSetV1.
    """
    fit_by_id, header = _validate_fit_view(fit_view)
    failures_map = _require_mapping(
        verifier_failures, "missing_verifier_failure", "verifier_failures"
    )
    facts_map = _require_mapping(binary_facts, "missing_binary_facts", "binary_facts")
    metadata_map = _require_mapping(
        repair_attempt_metadata, "missing_repair_attempt_metadata", "repair_attempt_metadata"
    )
    _scan_forbidden_keys(
        facts_map, A_FORBIDDEN_KEY_TOKENS, "binary_facts", forbidden_code="hidden_key"
    )
    _scan_forbidden_keys(
        metadata_map,
        A_FORBIDDEN_KEY_TOKENS,
        "repair_attempt_metadata",
        forbidden_code="hidden_key",
    )
    for label, mapping in (
        ("verifier_failures", failures_map),
        ("binary_facts", facts_map),
        ("repair_attempt_metadata", metadata_map),
    ):
        unknown = sorted(key for key in mapping if key not in fit_by_id)
        if unknown:
            raise FlowBridgeError(
                "unknown_case_id",
                label + " references cases outside the fit view: " + ", ".join(map(str, unknown)),
            )
    budget = _validate_budget(provider_cost_budget)

    cleaned_facts: dict[str, dict[str, Any]] = {}
    for case_id, value in facts_map.items():
        if not isinstance(value, Mapping):
            raise FlowBridgeError("invalid_facts", f"binary_facts.{case_id} must be an object")
        clean = _sanitize_case_metadata(
            value,
            path=f"binary_facts.{case_id}",
            fit_by_id=fit_by_id,
            case_id=str(case_id),
            empty_code="invalid_facts",
        )
        cleaned_facts[str(case_id)] = clean
    cleaned_metadata: dict[str, dict[str, Any]] = {}
    for case_id, value in metadata_map.items():
        if not isinstance(value, Mapping):
            raise FlowBridgeError(
                "invalid_repair_attempt_metadata",
                f"repair_attempt_metadata.{case_id} must be an object",
            )
        cleaned_metadata[str(case_id)] = _sanitize_case_metadata(
            value,
            path=f"repair_attempt_metadata.{case_id}",
            fit_by_id=fit_by_id,
            case_id=str(case_id),
            empty_code="invalid_repair_attempt_metadata",
        )

    failure_kinds: dict[str, str] = {}
    for case_id, kind in failures_map.items():
        if not isinstance(case_id, str) or case_id not in fit_by_id:
            raise FlowBridgeError("unknown_case_id", "verifier_failures references unknown case")
        if not isinstance(kind, str) or not kind or len(kind) > 128:
            raise FlowBridgeError(
                "missing_verifier_failure",
                f"verifier_failures.{case_id} must be a non-empty failure kind",
            )
        if not _is_safe_label(kind) or _contains_forbidden_marker(kind):
            raise FlowBridgeError(
                "invalid_verifier_failure",
                f"verifier_failures.{case_id} is not a safe failure kind",
            )
        if kind.lower() in NON_FAILURE_KINDS:
            raise FlowBridgeError(
                "not_a_failure",
                "non-failure verifier kind must not be emitted as FailureRecordV1",
            )
        case = fit_by_id[case_id]
        if not case["prepared"] or not case["supported"]:
            raise FlowBridgeError(
                "case_not_prepared",
                f"failed case {case_id} is not prepared/supported; refusing to fabricate a record",
            )
        failure_kinds[case_id] = kind

    if not failure_kinds:
        raise FlowBridgeError("no_failure_records", "no fit case has a recorded verifier failure")

    records: list[dict[str, Any]] = []
    for case_id in sorted(failure_kinds):
        case = fit_by_id[case_id]
        if case_id not in cleaned_facts or not cleaned_facts[case_id]:
            raise FlowBridgeError(
                "missing_binary_facts", f"failed case {case_id} has no relevant binary facts"
            )
        if case_id not in cleaned_metadata:
            raise FlowBridgeError(
                "missing_repair_attempt_metadata",
                f"failed case {case_id} has no repair attempt metadata",
            )
        records.append(
            {
                "schema_version": FAILURE_RECORD_SCHEMA_VERSION,
                "case_id": case_id,
                "split": "fit",
                "binary_sha256": case["binary_sha256"],
                "contract_sha256": case["contract_sha256"],
                "failure_class": case["defect_class"],
                "verifier_failure_kind": failure_kinds[case_id],
                "relevant_binary_facts": cleaned_facts[case_id],
                "repair_attempt_metadata": cleaned_metadata[case_id],
                "provider_cost_budget": copy.deepcopy(budget),
            }
        )
    return {
        "schema_version": FAILURE_RECORD_SET_SCHEMA_VERSION,
        "corpus_id": header["corpus_id"],
        "split": "fit",
        "records": records,
    }


build_failure_record_set = fit_view_to_failure_record_set


# ---------------------------------------------------------------------------
# B. SE-02 SkillHypothesisProposalV1 -> SE-03 loop proposal + sidecar
# ---------------------------------------------------------------------------

_PROPOSAL_KEYS = frozenset(
    {
        "schema_version",
        "arm",
        "status",
        "proposal_id",
        "proposal_sha256",
        "input_sha256",
        "corpus_id",
        "split",
        "provider_calls",
        "no_call",
        "attempts",
        "hypotheses",
    }
)
_ATTEMPT_KEYS = frozenset(
    {
        "attempt_index",
        "arm",
        "transport",
        "provider_called",
        "outcome",
        "error_code",
        "error",
        "requested_model",
        "actual_model",
        "provider_response_id",
        "prompt_sha256",
        "system_prompt_sha256",
        "user_prompt_sha256",
        "response_sha256",
        "usage",
        "token_budget",
        "max_tokens",
        "hypotheses_count",
    }
)
_HYPOTHESIS_KEYS = frozenset(
    {
        "schema_version",
        "arm",
        "id",
        "defect_class",
        "precondition",
        "behavior_change",
        "expected_invariant",
        "required_capability",
        "evidence_ids",
        "uncertainty",
        "applicability",
        "provenance",
    }
)
_PROVENANCE_KEYS = frozenset(
    {
        "arm",
        "transport",
        "input_sha256",
        "model_provider_identity",
        "prompt_sha256",
        "system_prompt_sha256",
        "user_prompt_sha256",
        "response_sha256",
        "usage",
        "token_budget",
        "attempt_index",
        "evidence_bindings",
    }
)
_MODEL_IDENTITY_KEYS = frozenset({"provider", "requested_model", "actual_model", "response_id"})
_USAGE_KEYS = frozenset({"prompt_tokens", "completion_tokens", "total_tokens"})
_BINDING_KEYS = frozenset(
    {"case_id", "binary_sha256", "contract_sha256", "failure_class", "verifier_failure_kind"}
)


def _require_str(value: Any, code: str, label: str, *, max_length: int | None = None) -> str:
    if not isinstance(value, str) or not value:
        raise FlowBridgeError(code, label + " must be a non-empty string")
    if max_length is not None and len(value) > max_length:
        raise FlowBridgeError(code, label + " is too long")
    return value


def _validate_usage(value: Any, code: str, label: str) -> None:
    mapping = _require_mapping(value, code, label)
    _require_exact_keys(mapping, _USAGE_KEYS, _USAGE_KEYS, code, label)
    for field in ("prompt_tokens", "completion_tokens"):
        item = mapping[field]
        if item is not None and (not _is_int(item) or item < 0):
            raise FlowBridgeError(code, f"{label}.{field} must be null or non-negative integer")
    if not _is_int(mapping["total_tokens"]) or mapping["total_tokens"] < 0:
        raise FlowBridgeError(code, f"{label}.total_tokens must be non-negative integer")


def _validate_attempt(attempt: Any, hypothesis_count: int) -> dict[str, Any]:
    mapping = _require_mapping(attempt, "bad_attempt", "attempt")
    _require_exact_keys(mapping, _ATTEMPT_KEYS, _ATTEMPT_KEYS, "bad_attempt", "attempt")
    if mapping["attempt_index"] != 1 or not _is_int(mapping["attempt_index"]):
        raise FlowBridgeError("bad_attempt", "attempt_index must be 1")
    if mapping["arm"] != ARM_LLM:
        raise FlowBridgeError("bad_attempt", "attempt.arm must be llm_proposer")
    if mapping["transport"] not in ("pipeline.ai.call_chat", "injected"):
        raise FlowBridgeError("bad_attempt", "attempt.transport is invalid")
    if mapping["provider_called"] is not True or mapping["outcome"] != "accepted":
        raise FlowBridgeError(
            "bad_attempt", "only a single accepted provider attempt can be bridged"
        )
    if mapping["error_code"] is not None or mapping["error"] is not None:
        raise FlowBridgeError("bad_attempt", "accepted attempt must not carry errors")
    for field in ("requested_model", "actual_model"):
        model = mapping[field]
        if not isinstance(model, str) or not (1 <= len(model) <= 128):
            raise FlowBridgeError("bad_attempt", f"attempt.{field} is invalid")
    if mapping["requested_model"] != mapping["actual_model"]:
        raise FlowBridgeError("bad_provenance", "requested_model and actual_model differ")
    response_id = mapping["provider_response_id"]
    if response_id is not None and (not isinstance(response_id, str) or len(response_id) > 256):
        raise FlowBridgeError(
            "bad_attempt", "provider_response_id must be string (max 256) or null"
        )
    for field in ("prompt_sha256", "system_prompt_sha256", "user_prompt_sha256", "response_sha256"):
        if not _is_sha256(mapping[field]):
            raise FlowBridgeError("bad_attempt", f"attempt.{field} must be 64 lowercase hex")
    _validate_usage(mapping["usage"], "bad_attempt", "attempt.usage")
    if not _is_int(mapping["token_budget"]) or not (
        1 <= mapping["token_budget"] <= MAX_TOKENS_LIMIT
    ):
        raise FlowBridgeError("bad_attempt", "attempt.token_budget invalid")
    if not _is_int(mapping["max_tokens"]) or not (1 <= mapping["max_tokens"] <= MAX_TOKENS_LIMIT):
        raise FlowBridgeError("bad_attempt", "attempt.max_tokens invalid")
    if not _is_int(mapping["hypotheses_count"]) or mapping["hypotheses_count"] != hypothesis_count:
        raise FlowBridgeError("bad_attempt", "attempt.hypotheses_count does not match hypotheses")
    return dict(mapping)


def _validate_source_hypothesis(
    raw: Any, index: int, attempt: dict[str, Any], proposal_input_sha: str
) -> dict[str, Any]:
    label = f"hypotheses[{index}]"
    mapping = _require_mapping(raw, "bad_hypothesis", label)
    _require_exact_keys(mapping, _HYPOTHESIS_KEYS, _HYPOTHESIS_KEYS, "bad_hypothesis", label)
    if mapping["schema_version"] != SKILL_HYPOTHESIS_SCHEMA_VERSION:
        raise FlowBridgeError("bad_hypothesis", f"{label}.schema_version must be SkillHypothesisV1")
    if mapping["arm"] != ARM_LLM:
        raise FlowBridgeError("bad_hypothesis", f"{label}.arm must be llm_proposer")
    hypothesis_id = mapping["id"]
    if not isinstance(hypothesis_id, str) or not HYPOTHESIS_ID_PATTERN.fullmatch(hypothesis_id):
        raise FlowBridgeError("bad_hypothesis", f"{label}.id is invalid")
    defect_class = mapping["defect_class"]
    if not _is_safe_label(defect_class) or _contains_forbidden_marker(defect_class):
        raise FlowBridgeError("bad_hypothesis", f"{label}.defect_class is invalid")
    for field, max_len in (
        ("precondition", 2000),
        ("behavior_change", 2000),
        ("expected_invariant", 512),
        ("required_capability", 128),
    ):
        value = _require_str(
            mapping[field], "bad_hypothesis", f"{label}.{field}", max_length=max_len
        )
        if _contains_forbidden_marker(value) and field == "required_capability":
            raise FlowBridgeError("bad_hypothesis", f"{label}.{field} contains a forbidden marker")
    evidence_ids = mapping["evidence_ids"]
    if not isinstance(evidence_ids, list) or not evidence_ids or len(evidence_ids) > 32:
        raise FlowBridgeError("bad_hypothesis", f"{label}.evidence_ids must be a non-empty list")
    if any(
        not isinstance(item, str) or not CASE_ID_PATTERN.fullmatch(item) for item in evidence_ids
    ):
        raise FlowBridgeError("bad_hypothesis", f"{label}.evidence_ids contains an invalid case id")
    if len(set(evidence_ids)) != len(evidence_ids):
        raise FlowBridgeError("bad_hypothesis", f"{label}.evidence_ids has duplicates")
    if any(_contains_forbidden_marker(item) for item in evidence_ids):
        raise FlowBridgeError(
            "bad_hypothesis", f"{label}.evidence_ids contains a hidden/validation/sealed marker"
        )
    uncertainty = _require_mapping(mapping["uncertainty"], "bad_hypothesis", f"{label}.uncertainty")
    _require_exact_keys(
        uncertainty,
        frozenset({"level", "statement"}),
        frozenset({"level", "statement"}),
        "bad_hypothesis",
        f"{label}.uncertainty",
    )
    if uncertainty["level"] not in ("low", "medium", "high"):
        raise FlowBridgeError("bad_hypothesis", f"{label}.uncertainty.level invalid")
    _require_str(
        uncertainty["statement"],
        "bad_hypothesis",
        f"{label}.uncertainty.statement",
        max_length=1000,
    )
    applicability = _require_mapping(
        mapping["applicability"], "bad_hypothesis", f"{label}.applicability"
    )
    _require_exact_keys(
        applicability,
        frozenset({"partition", "scope", "constraints"}),
        frozenset({"partition", "scope", "constraints"}),
        "bad_hypothesis",
        f"{label}.applicability",
    )
    if applicability["partition"] != "fit":
        raise FlowBridgeError("bad_hypothesis", f"{label}.applicability.partition must be fit")
    _require_str(
        applicability["scope"], "bad_hypothesis", f"{label}.applicability.scope", max_length=1000
    )
    constraints = applicability["constraints"]
    if (
        not isinstance(constraints, list)
        or not (1 <= len(constraints) <= 8)
        or any(not isinstance(item, str) or not item or len(item) > 512 for item in constraints)
    ):
        raise FlowBridgeError("bad_hypothesis", f"{label}.applicability.constraints invalid")
    provenance = _require_mapping(mapping["provenance"], "bad_provenance", f"{label}.provenance")
    _require_exact_keys(
        provenance, _PROVENANCE_KEYS, _PROVENANCE_KEYS, "bad_provenance", f"{label}.provenance"
    )
    if provenance["arm"] != ARM_LLM:
        raise FlowBridgeError("bad_provenance", f"{label}.provenance.arm invalid")
    if provenance["transport"] != attempt["transport"]:
        raise FlowBridgeError(
            "bad_provenance", f"{label}.provenance.transport does not match attempt"
        )
    if provenance["input_sha256"] != proposal_input_sha:
        raise FlowBridgeError(
            "bad_provenance", f"{label}.provenance.input_sha256 does not match proposal"
        )
    for field in ("prompt_sha256", "system_prompt_sha256", "user_prompt_sha256", "response_sha256"):
        if not _is_sha256(provenance[field]) or provenance[field] != attempt[field]:
            raise FlowBridgeError(
                "bad_provenance", f"{label}.provenance.{field} does not match attempt"
            )
    _validate_usage(provenance["usage"], "bad_provenance", f"{label}.provenance.usage")
    if provenance["usage"] != attempt["usage"]:
        raise FlowBridgeError("bad_provenance", f"{label}.provenance.usage does not match attempt")
    if provenance["token_budget"] != attempt["token_budget"]:
        raise FlowBridgeError(
            "bad_provenance", f"{label}.provenance.token_budget does not match attempt"
        )
    if provenance["attempt_index"] != 1 or not _is_int(provenance["attempt_index"]):
        raise FlowBridgeError("bad_provenance", f"{label}.provenance.attempt_index invalid")
    identity = _require_mapping(
        provenance["model_provider_identity"],
        "bad_provenance",
        f"{label}.provenance.model_provider_identity",
    )
    _require_exact_keys(
        identity,
        _MODEL_IDENTITY_KEYS,
        _MODEL_IDENTITY_KEYS,
        "bad_provenance",
        f"{label}.provenance.model_provider_identity",
    )
    if not isinstance(identity["provider"], str) or not (1 <= len(identity["provider"]) <= 128):
        raise FlowBridgeError(
            "bad_provenance", f"{label}.provenance.model_provider_identity.provider invalid"
        )
    for field in ("requested_model", "actual_model"):
        if not isinstance(identity[field], str) or not (1 <= len(identity[field]) <= 128):
            raise FlowBridgeError(
                "bad_provenance", f"{label}.provenance.model_provider_identity.{field} invalid"
            )
    if (
        identity["requested_model"] != attempt["requested_model"]
        or identity["actual_model"] != attempt["actual_model"]
    ):
        raise FlowBridgeError(
            "bad_provenance", f"{label}.provenance.model_provider_identity model mismatch"
        )
    if identity["actual_model"] != identity["requested_model"]:
        raise FlowBridgeError(
            "bad_provenance",
            f"{label}.provenance.model_provider_identity requested/actual mismatch",
        )
    if identity["response_id"] != attempt["provider_response_id"]:
        raise FlowBridgeError(
            "bad_provenance", f"{label}.provenance.model_provider_identity.response_id mismatch"
        )
    if identity["response_id"] is not None and (
        not isinstance(identity["response_id"], str) or len(identity["response_id"]) > 256
    ):
        raise FlowBridgeError(
            "bad_provenance", f"{label}.provenance.model_provider_identity.response_id invalid"
        )
    bindings = provenance["evidence_bindings"]
    if not isinstance(bindings, list) or not bindings or len(bindings) > 32:
        raise FlowBridgeError(
            "bad_provenance", f"{label}.provenance.evidence_bindings must be a non-empty list"
        )
    binding_ids: list[str] = []
    for binding_index, binding in enumerate(bindings):
        b = _require_mapping(
            binding, "bad_provenance", f"{label}.provenance.evidence_bindings[{binding_index}]"
        )
        _require_exact_keys(
            b,
            _BINDING_KEYS,
            _BINDING_KEYS,
            "bad_provenance",
            f"{label}.provenance.evidence_bindings[{binding_index}]",
        )
        if not isinstance(b["case_id"], str) or not CASE_ID_PATTERN.fullmatch(b["case_id"]):
            raise FlowBridgeError(
                "bad_provenance", f"{label}.provenance.evidence_bindings case_id invalid"
            )
        for field in ("binary_sha256", "contract_sha256"):
            if not _is_sha256(b[field]):
                raise FlowBridgeError(
                    "bad_provenance", f"{label}.provenance.evidence_bindings.{field} invalid"
                )
        if not _is_safe_label(b["failure_class"]) or b["failure_class"] != defect_class:
            raise FlowBridgeError(
                "bad_provenance",
                f"{label}.provenance.evidence_bindings.failure_class does not match hypothesis",
            )
        if (
            not _is_safe_label(b["verifier_failure_kind"])
            or b["verifier_failure_kind"].lower() in NON_FAILURE_KINDS
        ):
            raise FlowBridgeError(
                "bad_provenance",
                f"{label}.provenance.evidence_bindings.verifier_failure_kind invalid",
            )
        binding_ids.append(b["case_id"])
    if len(set(binding_ids)) != len(binding_ids) or sorted(binding_ids) != sorted(evidence_ids):
        raise FlowBridgeError(
            "bad_provenance", f"{label}.provenance.evidence_bindings do not match evidence_ids"
        )
    return dict(mapping)


def _validate_source_proposal(proposal: Any) -> dict[str, Any]:
    mapping = _require_mapping(proposal, "invalid_source_proposal", "proposal")
    _scan_forbidden_keys(
        mapping, B_FORBIDDEN_KEY_TOKENS, "proposal", forbidden_code="forbidden_key"
    )
    _scan_forbidden_text(mapping, "proposal")
    _require_exact_keys(
        mapping, _PROPOSAL_KEYS, _PROPOSAL_KEYS, "invalid_source_proposal", "proposal"
    )
    if mapping["schema_version"] != SKILL_PROPOSAL_SCHEMA_VERSION:
        raise FlowBridgeError(
            "invalid_source_proposal", "proposal.schema_version must be SkillHypothesisProposalV1"
        )
    if mapping["arm"] != ARM_LLM:
        raise FlowBridgeError("invalid_source_proposal", "proposal.arm must be llm_proposer")
    if mapping["status"] != "proposed":
        raise FlowBridgeError("failed_proposal", "only a proposed SE-02 proposal can be bridged")
    if mapping["split"] != "fit":
        raise FlowBridgeError("non_fit_split", "proposal.split must be fit")
    if not isinstance(mapping["corpus_id"], str) or not CORPUS_ID_PATTERN.fullmatch(
        mapping["corpus_id"]
    ):
        raise FlowBridgeError("invalid_source_proposal", "proposal.corpus_id invalid")
    if not isinstance(mapping["proposal_id"], str) or not PROPOSAL_ID_PATTERN.fullmatch(
        mapping["proposal_id"]
    ):
        raise FlowBridgeError("invalid_source_proposal", "proposal.proposal_id invalid")
    if not _is_sha256(mapping["proposal_sha256"]) or not _is_sha256(mapping["input_sha256"]):
        raise FlowBridgeError("invalid_source_proposal", "proposal hashes must be 64 lowercase hex")
    if mapping["provider_calls"] != 1 or mapping["no_call"] is not False:
        raise FlowBridgeError(
            "invalid_source_proposal",
            "proposal must record exactly one provider call and no_call=false",
        )
    attempts = mapping["attempts"]
    if not isinstance(attempts, list) or len(attempts) != 1:
        raise FlowBridgeError(
            "invalid_source_proposal", "proposal must contain exactly one attempt"
        )
    hypotheses = mapping["hypotheses"]
    if not isinstance(hypotheses, list) or not hypotheses:
        raise FlowBridgeError("no_hypotheses", "proposal has no hypotheses")
    attempt = _validate_attempt(attempts[0], len(hypotheses))
    source_clean = []
    seen: set[str] = set()
    for index, raw in enumerate(hypotheses):
        clean = _validate_source_hypothesis(raw, index, attempt, mapping["input_sha256"])
        if clean["id"] in seen:
            raise FlowBridgeError(
                "duplicate_hypothesis_id", "duplicate hypothesis id " + clean["id"]
            )
        seen.add(clean["id"])
        source_clean.append(clean)
    body = {
        key: value
        for key, value in mapping.items()
        if key not in ("proposal_id", "proposal_sha256")
    }
    digest = _sha256_json(body)
    if mapping["proposal_sha256"] != digest:
        raise FlowBridgeError(
            "hash_mismatch", "proposal_sha256 does not match canonical proposal body"
        )
    if mapping["proposal_id"] != "propose-" + digest[:16]:
        raise FlowBridgeError("hash_mismatch", "proposal_id does not match canonical proposal body")
    return {
        "proposal": copy.deepcopy(dict(mapping)),
        "attempt": attempt,
        "hypotheses": source_clean,
        "source_proposal_sha256": digest,
        "loop_proposal_id": mapping["proposal_id"],
    }


def bridge_skill_hypothesis_proposal(proposal: Any) -> dict[str, Any]:
    """Map SE-02 SkillHypothesisProposalV1 to SE-03 loop proposal + sidecar.

    SE-03 critic input requires numeric schema_version=1 and exact hypothesis
    keys {id, defect_class, precondition, behavior_change, evidence}; evidence
    is mapped from SE-02 evidence_ids. Extended fields/provenance move to the
    sidecar. The verified SE-02 proposal hash/id is preserved (top-level and
    sidecar). Forbidden patch/shell/verdict/oracle/import keys/content and
    tampered hashes/provenance fail closed.
    """
    validated = _validate_source_proposal(proposal)
    source = validated["proposal"]
    loop_hypotheses: list[dict[str, Any]] = []
    sidecar_hypotheses: list[dict[str, Any]] = []
    for hypothesis in validated["hypotheses"]:
        loop_hypotheses.append(
            {
                "id": hypothesis["id"],
                "defect_class": hypothesis["defect_class"],
                "precondition": hypothesis["precondition"],
                "behavior_change": hypothesis["behavior_change"],
                "evidence": list(hypothesis["evidence_ids"]),
            }
        )
        sidecar_hypotheses.append(
            {
                "id": hypothesis["id"],
                "source_evidence_ids": list(hypothesis["evidence_ids"]),
                "expected_invariant": hypothesis["expected_invariant"],
                "required_capability": hypothesis["required_capability"],
                "uncertainty": copy.deepcopy(hypothesis["uncertainty"]),
                "applicability": copy.deepcopy(hypothesis["applicability"]),
                "provenance": copy.deepcopy(hypothesis["provenance"]),
            }
        )
    loop_proposal = {
        "schema_version": LOOP_PROPOSAL_SCHEMA_VERSION,
        "proposal_id": validated["loop_proposal_id"],
        "hypotheses": loop_hypotheses,
    }
    loop_sha = _sha256_json(loop_proposal)
    sidecar = {
        "schema_version": SIDECAR_SCHEMA_VERSION,
        "source_proposal_id": source["proposal_id"],
        "source_proposal_sha256": validated["source_proposal_sha256"],
        "source_input_sha256": source["input_sha256"],
        "source_arm": source["arm"],
        "source_proposal_schema_version": source["schema_version"],
        "source_status": source["status"],
        "loop_proposal_sha256": loop_sha,
        "hypotheses": sidecar_hypotheses,
    }
    return {
        "schema_version": LOOP_BRIDGE_SCHEMA_VERSION,
        "source_proposal_id": source["proposal_id"],
        "source_proposal_sha256": validated["source_proposal_sha256"],
        "source_input_sha256": source["input_sha256"],
        "source_arm": source["arm"],
        "loop_proposal": loop_proposal,
        "loop_proposal_sha256": loop_sha,
        "provenance_sidecar": sidecar,
    }


skill_hypothesis_to_loop_bridge = bridge_skill_hypothesis_proposal


# ---------------------------------------------------------------------------
# C. Optional handoff: SE-03 loop result/critic record -> SE-01 metadata
# ---------------------------------------------------------------------------

_LOOP_PROPOSAL_KEYS = frozenset({"schema_version", "proposal_id", "hypotheses", "routes"})
_LOOP_HYPOTHESIS_KEYS = frozenset(
    {"id", "defect_class", "precondition", "behavior_change", "evidence"}
)
_LOOP_RESULT_KEYS = frozenset(
    {
        "schema_version",
        "proposal_id",
        "proposal_sha256",
        "accepted",
        "stages",
        "judge",
        "demo_only",
        "fit_evidence_sha256",
        "critic_records",
        "decisions",
        "revision",
        "ledger",
    }
)
_CRITIC_RECORD_KEYS = frozenset(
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


def _validate_loop_proposal(proposal: Any) -> dict[str, Any]:
    mapping = _require_mapping(proposal, "bad_loop_proposal", "loop_proposal")
    _scan_forbidden_keys(
        mapping, B_FORBIDDEN_KEY_TOKENS, "loop_proposal", forbidden_code="forbidden_key"
    )
    _scan_forbidden_text(mapping, "loop_proposal")
    unknown = set(mapping) - _LOOP_PROPOSAL_KEYS
    if unknown:
        raise FlowBridgeError(
            "bad_loop_proposal", "loop_proposal has unexpected keys: " + ", ".join(sorted(unknown))
        )
    if mapping.get("schema_version") != LOOP_PROPOSAL_SCHEMA_VERSION or not _is_int(
        mapping.get("schema_version")
    ):
        raise FlowBridgeError("bad_loop_proposal", "loop_proposal.schema_version must be numeric 1")
    proposal_id = _require_str(
        mapping.get("proposal_id"), "bad_loop_proposal", "loop_proposal.proposal_id"
    )
    if not LOOP_PROPOSAL_ID_PATTERN.fullmatch(proposal_id):
        raise FlowBridgeError(
            "bad_loop_proposal", "loop_proposal.proposal_id has invalid characters"
        )
    if "routes" in mapping and not isinstance(mapping["routes"], list):
        raise FlowBridgeError("bad_loop_proposal", "loop_proposal.routes must be a list")
    hypotheses = mapping.get("hypotheses")
    if not isinstance(hypotheses, list) or not hypotheses:
        raise FlowBridgeError(
            "bad_loop_proposal", "loop_proposal.hypotheses must be a non-empty list"
        )
    for index, raw in enumerate(hypotheses):
        label = f"loop_proposal.hypotheses[{index}]"
        h = _require_mapping(raw, "bad_loop_proposal", label)
        _scan_forbidden_keys(h, B_FORBIDDEN_KEY_TOKENS, label, forbidden_code="forbidden_key")
        _scan_forbidden_text(h, label)
        _require_exact_keys(
            h, _LOOP_HYPOTHESIS_KEYS, _LOOP_HYPOTHESIS_KEYS, "bad_loop_proposal", label
        )
        if not isinstance(h["id"], str) or not HYPOTHESIS_ID_PATTERN.fullmatch(h["id"]):
            raise FlowBridgeError("bad_loop_proposal", f"{label}.id invalid")
        for field in ("defect_class", "precondition", "behavior_change"):
            _require_str(h[field], "bad_loop_proposal", f"{label}.{field}")
        evidence = h["evidence"]
        if not isinstance(evidence, list) or any(
            not isinstance(item, str) or not item for item in evidence
        ):
            raise FlowBridgeError(
                "bad_loop_proposal", f"{label}.evidence must be a list of strings"
            )
    return copy.deepcopy(dict(mapping))


def _validate_critic_record(record: Any, index: int) -> dict[str, Any]:
    label = f"critic_records[{index}]"
    mapping = _require_mapping(record, "bad_critic_record", label)
    _scan_forbidden_keys(
        mapping,
        C_FORBIDDEN_KEY_TOKENS,
        label,
        forbidden_code="forbidden_key",
        allowed_keys=C_ALLOWED_KEYS,
    )
    _scan_forbidden_text(mapping, label)
    _require_exact_keys(
        mapping, _CRITIC_RECORD_KEYS, _CRITIC_RECORD_KEYS, "bad_critic_record", label
    )
    if mapping["schema_version"] != 1 or not _is_int(mapping["schema_version"]):
        raise FlowBridgeError("bad_critic_record", f"{label}.schema_version must be numeric 1")
    for field in ("record_id", "judge_id", "judge_version", "mode"):
        _require_str(mapping[field], "bad_critic_record", f"{label}.{field}")
    for field in (
        "proposal_sha256",
        "prompt_sha256",
        "fit_evidence_sha256",
        "input_sha256",
        "output_sha256",
    ):
        if not _is_sha256(mapping[field]):
            raise FlowBridgeError("bad_critic_record", f"{label}.{field} must be 64 lowercase hex")
    if mapping["sealed_visible"] is not False:
        raise FlowBridgeError("bad_critic_record", f"{label}.sealed_visible must be false")
    visible = mapping["visible_inputs"]
    if not isinstance(visible, list) or any(
        not isinstance(item, str) or not item for item in visible
    ):
        raise FlowBridgeError(
            "bad_critic_record", f"{label}.visible_inputs must be a list of strings"
        )
    for item in visible:
        lowered = item.lower()
        if any(
            token in lowered
            for token in (
                "sealed",
                "holdout",
                "heldout",
                "held_out",
                "hold_out",
                "validation",
                "measurement",
                "reserve",
            )
        ):
            raise FlowBridgeError(
                "bad_critic_record", f"{label}.visible_inputs exposes held-out/sealed data"
            )
    if not isinstance(mapping["judge_called"], bool):
        raise FlowBridgeError("bad_critic_record", f"{label}.judge_called must be boolean")
    if not isinstance(mapping["verdict"], Mapping):
        raise FlowBridgeError("bad_critic_record", f"{label}.verdict must be an object")
    _require_str(mapping["authority"], "bad_critic_record", f"{label}.authority")
    return copy.deepcopy(dict(mapping))


def loop_result_to_se01_handoff(loop_result: Any, proposal: Any) -> dict[str, Any]:
    """Optional SE-03 loop result/critic record -> SE-01 handoff metadata.

    Verifies the loop result/proposal hash/judge/critic visibility and returns
    a deterministic handoff document carrying the SE-03-compatible proposal and
    critic records for SE-01 review. It does NOT claim that #489 orchestrate_gate
    accepts a loop result directly: SE-01 still validates its six gate
    manifests + independent verifier evidence and remains the sole ledger writer.
    """
    result = _require_mapping(loop_result, "bad_loop_result", "loop_result")
    _scan_forbidden_keys(
        result,
        C_FORBIDDEN_KEY_TOKENS,
        "loop_result",
        forbidden_code="forbidden_key",
        allowed_keys=C_ALLOWED_KEYS,
    )
    missing = sorted(_LOOP_RESULT_KEYS - set(result))
    if missing:
        raise FlowBridgeError(
            "bad_loop_result", "loop_result is missing keys: " + ", ".join(missing)
        )
    if result["schema_version"] != 1 or not _is_int(result["schema_version"]):
        raise FlowBridgeError("bad_loop_result", "loop_result.schema_version must be numeric 1")
    _require_str(result["proposal_id"], "bad_loop_result", "loop_result.proposal_id")
    if not _is_sha256(result["proposal_sha256"]):
        raise FlowBridgeError(
            "bad_loop_result", "loop_result.proposal_sha256 must be 64 lowercase hex"
        )
    if not isinstance(result["accepted"], bool) or not isinstance(result["demo_only"], bool):
        raise FlowBridgeError("bad_loop_result", "loop_result accepted/demo_only must be boolean")
    if not isinstance(result["stages"], list) or any(
        not isinstance(item, str) for item in result["stages"]
    ):
        raise FlowBridgeError("bad_loop_result", "loop_result.stages must be a list of strings")
    if not _is_sha256(result["fit_evidence_sha256"]):
        raise FlowBridgeError(
            "bad_loop_result", "loop_result.fit_evidence_sha256 must be 64 lowercase hex"
        )
    if not _is_int(result["revision"]):
        raise FlowBridgeError("bad_loop_result", "loop_result.revision must be an integer")
    judge = _require_mapping(result["judge"], "bad_loop_result", "loop_result.judge")
    for field in ("judge_id", "judge_version", "mode"):
        _require_str(judge.get(field), "bad_loop_result", f"loop_result.judge.{field}")
    if not _is_sha256(judge.get("prompt_sha256")):
        raise FlowBridgeError("bad_loop_result", "loop_result.judge.prompt_sha256 invalid")
    proposals_checked = _validate_loop_proposal(proposal)
    loop_sha = _sha256_json(proposals_checked)
    if (
        proposals_checked["proposal_id"] != result["proposal_id"]
        or loop_sha != result["proposal_sha256"]
    ):
        raise FlowBridgeError("hash_mismatch", "loop proposal hash/id does not match loop_result")
    records = result["critic_records"]
    if not isinstance(records, list) or not records:
        raise FlowBridgeError("bad_loop_result", "loop_result.critic_records must be non-empty")
    clean_records = [_validate_critic_record(record, index) for index, record in enumerate(records)]
    for record in clean_records:
        if record["proposal_sha256"] != result["proposal_sha256"]:
            raise FlowBridgeError(
                "bad_critic_record", "critic record proposal_sha256 does not match loop_result"
            )
        if record["proposal_id"] is not None and record["proposal_id"] != result["proposal_id"]:
            raise FlowBridgeError(
                "bad_critic_record", "critic record proposal_id does not match loop_result"
            )
        if record["fit_evidence_sha256"] != result["fit_evidence_sha256"]:
            raise FlowBridgeError(
                "bad_critic_record", "critic record fit_evidence_sha256 does not match loop_result"
            )
    decisions = result["decisions"]
    if not isinstance(decisions, list):
        raise FlowBridgeError("bad_loop_result", "loop_result.decisions must be a list")
    ledger = result["ledger"]
    if not isinstance(ledger, Mapping):
        raise FlowBridgeError("bad_loop_result", "loop_result.ledger must be an object")
    return {
        "schema_version": SE01_HANDOFF_SCHEMA_VERSION,
        "proposal": proposals_checked,
        "proposal_id": result["proposal_id"],
        "proposal_sha256": result["proposal_sha256"],
        "loop_result_sha256": _sha256_json(result),
        "accepted": result["accepted"],
        "demo_only": result["demo_only"],
        "stages": list(result["stages"]),
        "judge": copy.deepcopy(dict(judge)),
        "critic_records": copy.deepcopy(clean_records),
        "decisions": copy.deepcopy(decisions),
        "fit_evidence_sha256": result["fit_evidence_sha256"],
        "ledger_revision": result["revision"],
        "ledger_sha256": _sha256_json(ledger),
        "handoff_note": (
            "SE-01 handoff metadata only; #489 orchestrate_gate still requires six gate "
            "manifests plus independent verifier evidence and is the sole ledger writer. "
            "This helper does not make a loop result directly executable by SE-01."
        ),
    }
