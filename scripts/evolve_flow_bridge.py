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
   hypotheses with id/defect_class/precondition/behavior_change/evidence and
   propagated binary_sha256/contract_sha256 scope), mapping evidence_ids ->
   evidence and moving extra fields/provenance into a provenance sidecar.
   The scope is derived from the grounded evidence bindings; mixed scopes fail
   closed. The SE-02 source proposal hash/id is verified and preserved;
   forbidden patch/verdict/oracle keys/content are rejected.
B2. failure_record_set_to_fit_evidence(...): SE-02 FailureRecordSetV1 ->
   #484 SE-03 fit_evidence shape ({schema_version: 1, sweep_id, failures}),
   with recorded binary/contract scope on every failure row and strict input
   digest resolution (fit view / explicit mapping / record facts; no
   fabrication). corpus_id/records/split are consumed, never copied.
C. loop_result_to_se01_handoff(...): handoff helper for #484 SE-03 post-gate
   and SE-03B pre-gate loop results/critic records. Supports both strictly
   separated modes (handoff_mode=post_gate/pre_gate), rejects mixed shapes,
   verifies raw critic output, canonical record ids/hashes, production judge,
   advisory authority and scoped hypotheses/active skills. #489 SE-01 live
   orchestration still requires its six gate manifests + independent verifier
   evidence and remains the sole ledger writer.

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
        "input_sha256": mapping.get("input_sha256"),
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
    scopes = {(b["binary_sha256"], b["contract_sha256"]) for b in bindings}
    if len(scopes) != 1:
        raise FlowBridgeError(
            "scope_conflict",
            f"{label} evidence_bindings span multiple binary/contract scopes; "
            "SE-03 scoped hypotheses require one recorded scope",
        )
    binary_sha, contract_sha = next(iter(scopes))
    clean = dict(mapping)
    clean["binary_sha256"] = binary_sha
    clean["contract_sha256"] = contract_sha
    return clean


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

    SE-03 critic input requires numeric schema_version=1 and hypothesis keys
    {id, defect_class, precondition, behavior_change, evidence, binary_sha256,
    contract_sha256}; evidence is mapped from SE-02 evidence_ids and the
    binary/contract scope is derived from the grounded evidence_bindings (all
    cited cases must share one scope; mixed scopes fail closed). Extended
    fields/provenance move to the sidecar. The verified SE-02 proposal hash/id
    is preserved (top-level and sidecar). Forbidden patch/shell/verdict/oracle/
    import keys/content and tampered hashes/provenance fail closed.
    """
    validated = _validate_source_proposal(proposal)
    source = validated["proposal"]
    loop_hypotheses: list[dict[str, Any]] = []
    sidecar_hypotheses: list[dict[str, Any]] = []
    for hypothesis in validated["hypotheses"]:
        scope = {
            "binary_sha256": hypothesis["binary_sha256"],
            "contract_sha256": hypothesis["contract_sha256"],
        }
        loop_hypotheses.append(
            {
                "id": hypothesis["id"],
                "defect_class": hypothesis["defect_class"],
                "precondition": hypothesis["precondition"],
                "behavior_change": hypothesis["behavior_change"],
                "evidence": list(hypothesis["evidence_ids"]),
                "binary_sha256": scope["binary_sha256"],
                "contract_sha256": scope["contract_sha256"],
            }
        )
        sidecar_hypotheses.append(
            {
                "id": hypothesis["id"],
                "source_evidence_ids": list(hypothesis["evidence_ids"]),
                "scope": copy.deepcopy(scope),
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
# B2. FailureRecordSetV1 -> SE-03 fit_evidence (+ scope propagation)
# ---------------------------------------------------------------------------

FIT_EVIDENCE_SCHEMA_VERSION = 1
FIT_EVIDENCE_KEYS = frozenset({"schema_version", "sweep_id", "failures"})
_FIT_ROW_ALLOWED_KEYS = frozenset(
    {
        "case_id",
        "defect_class",
        "input_sha256",
        "binary_sha256",
        "contract_sha256",
        "result",
        "reject_reason",
        "reason",
    }
)
_FAILURE_RECORD_SET_KEYS = frozenset({"schema_version", "corpus_id", "split", "records"})
_FAILURE_RECORD_KEYS = frozenset(
    {
        "schema_version",
        "case_id",
        "split",
        "binary_sha256",
        "contract_sha256",
        "failure_class",
        "verifier_failure_kind",
        "relevant_binary_facts",
        "repair_attempt_metadata",
        "provider_cost_budget",
    }
)


def _validate_failure_record_for_fit(record: Any, index: int) -> dict[str, Any]:
    label = f"record_set.records[{index}]"
    mapping = _require_mapping(record, "invalid_failure_record", label)
    _scan_forbidden_keys(mapping, A_FORBIDDEN_KEY_TOKENS, label, forbidden_code="hidden_key")
    _require_exact_keys(
        mapping, _FAILURE_RECORD_KEYS, _FAILURE_RECORD_KEYS, "invalid_failure_record", label
    )
    if mapping["schema_version"] != FAILURE_RECORD_SCHEMA_VERSION:
        raise FlowBridgeError(
            "invalid_failure_record", f"{label}.schema_version must be FailureRecordV1"
        )
    if mapping["split"] != "fit":
        raise FlowBridgeError("non_fit_split", f"{label}.split must be fit")
    case_id = mapping["case_id"]
    if not isinstance(case_id, str) or not CASE_ID_PATTERN.fullmatch(case_id):
        raise FlowBridgeError("invalid_failure_record", f"{label}.case_id invalid")
    if _contains_forbidden_marker(case_id):
        raise FlowBridgeError("hidden_key", f"{label}.case_id contains a hidden marker")
    for field in ("binary_sha256", "contract_sha256"):
        if not _is_sha256(mapping[field]):
            raise FlowBridgeError("invalid_failure_record", f"{label}.{field} invalid")
    failure_class = mapping["failure_class"]
    if not _is_safe_label(failure_class) or _contains_forbidden_marker(failure_class):
        raise FlowBridgeError("invalid_failure_record", f"{label}.failure_class invalid")
    verifier_kind = mapping["verifier_failure_kind"]
    if (
        not _is_safe_label(verifier_kind)
        or _contains_forbidden_marker(verifier_kind)
        or verifier_kind.lower() in NON_FAILURE_KINDS
    ):
        raise FlowBridgeError("invalid_failure_record", f"{label}.verifier_failure_kind invalid")
    facts = _require_mapping(
        mapping["relevant_binary_facts"], "invalid_failure_record", f"{label}.relevant_binary_facts"
    )
    metadata = _require_mapping(
        mapping["repair_attempt_metadata"],
        "invalid_failure_record",
        f"{label}.repair_attempt_metadata",
    )
    if not facts:
        raise FlowBridgeError(
            "invalid_failure_record", f"{label}.relevant_binary_facts must be non-empty"
        )
    _scan_forbidden_keys(
        facts, A_FORBIDDEN_KEY_TOKENS, f"{label}.relevant_binary_facts", forbidden_code="hidden_key"
    )
    _scan_forbidden_keys(
        metadata,
        A_FORBIDDEN_KEY_TOKENS,
        f"{label}.repair_attempt_metadata",
        forbidden_code="hidden_key",
    )
    _validate_budget(mapping["provider_cost_budget"])
    return {
        "case_id": case_id,
        "binary_sha256": mapping["binary_sha256"],
        "contract_sha256": mapping["contract_sha256"],
        "failure_class": failure_class,
        "verifier_failure_kind": verifier_kind,
        "relevant_binary_facts": dict(facts),
        "repair_attempt_metadata": dict(metadata),
    }


def _validate_record_set_for_fit(
    record_set: Any,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    mapping = _require_mapping(record_set, "invalid_failure_record_set", "record_set")
    _scan_forbidden_keys(mapping, A_FORBIDDEN_KEY_TOKENS, "record_set", forbidden_code="hidden_key")
    _require_exact_keys(
        mapping,
        _FAILURE_RECORD_SET_KEYS,
        _FAILURE_RECORD_SET_KEYS,
        "invalid_failure_record_set",
        "record_set",
    )
    if mapping["schema_version"] != FAILURE_RECORD_SET_SCHEMA_VERSION:
        raise FlowBridgeError(
            "invalid_failure_record_set",
            "record_set.schema_version must be FailureRecordSetV1",
        )
    if mapping["split"] != "fit":
        raise FlowBridgeError(
            "non_fit_split", "record_set.split must be fit; non-fit record sets cannot be bridged"
        )
    corpus_id = mapping["corpus_id"]
    if not isinstance(corpus_id, str) or not CORPUS_ID_PATTERN.fullmatch(corpus_id):
        raise FlowBridgeError("invalid_failure_record_set", "record_set.corpus_id invalid")
    records = mapping["records"]
    if not isinstance(records, list) or not records:
        raise FlowBridgeError(
            "invalid_failure_record_set", "record_set.records must be a non-empty list"
        )
    clean: dict[str, dict[str, Any]] = {}
    for index, raw in enumerate(records):
        record = _validate_failure_record_for_fit(raw, index)
        if record["case_id"] in clean:
            raise FlowBridgeError("duplicate_case_id", "duplicate case_id " + record["case_id"])
        clean[record["case_id"]] = record
    return {"corpus_id": corpus_id}, clean


def _input_sha_from_sources(
    record: dict[str, Any],
    *,
    fit_by_id: dict[str, dict[str, Any]] | None,
    input_sha256_by_case: Mapping[str, str] | None,
) -> str:
    case_id = record["case_id"]
    candidates: list[tuple[str, str]] = []
    if input_sha256_by_case is not None:
        value = input_sha256_by_case.get(case_id)
        if not isinstance(value, str) or not value.strip():
            raise FlowBridgeError(
                "missing_input_sha256",
                f"input_sha256_by_case[{case_id}] must be a non-empty string",
            )
        candidates.append(("input_sha256_by_case", value))
    if fit_by_id is not None:
        case = fit_by_id.get(case_id)
        if case is None:
            raise FlowBridgeError(
                "unknown_case_id", f"record case {case_id} is not present in the fit view"
            )
        for field in ("binary_sha256", "contract_sha256"):
            if case[field] != record[field]:
                raise FlowBridgeError(
                    "fit_view_mismatch",
                    f"record {case_id}.{field} does not match the fit view case",
                )
        if case["defect_class"] != record["failure_class"]:
            raise FlowBridgeError(
                "fit_view_mismatch",
                f"record {case_id}.failure_class does not match the fit view defect_class",
            )
        fit_input = case.get("input_sha256")
        if fit_input is not None:
            if not isinstance(fit_input, str) or not fit_input.strip():
                raise FlowBridgeError(
                    "invalid_fit_view", f"fit case {case_id}.input_sha256 is invalid"
                )
            candidates.append(("fit_view", fit_input))
    for source_name, source in (
        ("relevant_binary_facts", record["relevant_binary_facts"]),
        ("repair_attempt_metadata", record["repair_attempt_metadata"]),
    ):
        if "input_sha256" in source:
            value = source["input_sha256"]
            if not isinstance(value, str) or not value.strip():
                raise FlowBridgeError(
                    "missing_input_sha256",
                    f"{source_name}.input_sha256 for {case_id} must be a non-empty string",
                )
            candidates.append((source_name, value))
    if not candidates:
        raise FlowBridgeError(
            "missing_input_sha256",
            f"case {case_id} has no input_sha256 in the record set; supply a fit view or "
            "input_sha256_by_case (no fabrication)",
        )
    values = {value for _, value in candidates}
    if len(values) != 1:
        raise FlowBridgeError(
            "input_sha_mismatch",
            f"case {case_id} has conflicting input_sha256 values from "
            + ", ".join(sorted({name for name, _ in candidates})),
        )
    return candidates[0][1]


def failure_record_set_to_fit_evidence(
    record_set: Any,
    fit_view: Any = None,
    *,
    input_sha256_by_case: Any = None,
    sweep_id: str | None = None,
) -> dict[str, Any]:
    """Map an SE-02 FailureRecordSetV1 to the SE-03 (#484) fit_evidence shape.

    The #484 critic expects exactly {schema_version: 1, sweep_id, failures}
    (FIT_EVIDENCE_KEYS) where each failure row has case_id, defect_class,
    input_sha256 and recorded binary_sha256/contract_sha256 scope. The input
    record set's corpus_id/records/split keys are consumed and never copied
    into the fit evidence; corpus_id becomes sweep_id unless overridden.

    FailureRecordV1 has no input_sha256 field, so the input digest must come
    from a supplied SE-00 fit view (case_id -> input_sha256, with binary/
    contract/defect cross-checks), an explicit input_sha256_by_case mapping,
    or an input_sha256 carried in relevant_binary_facts/repair_attempt_metadata.
    Missing or conflicting digests fail closed; nothing is fabricated.
    """
    header, records = _validate_record_set_for_fit(record_set)
    fit_by_id: dict[str, dict[str, Any]] | None = None
    if fit_view is not None:
        fit_by_id, _ = _validate_fit_view(fit_view)
    mapping: Mapping[str, Any] | None = None
    if input_sha256_by_case is not None:
        mapping = _require_mapping(
            input_sha256_by_case, "invalid_input_sha256_mapping", "input_sha256_by_case"
        )
        if set(mapping) != set(records):
            missing = sorted(set(records) - set(mapping))
            extra = sorted(set(mapping) - set(records))
            raise FlowBridgeError(
                "invalid_input_sha256_mapping",
                f"input_sha256_by_case must cover exactly record case ids "
                f"(missing={missing}, extra={extra})",
            )
    resolved_sweep = header["corpus_id"] if sweep_id is None else sweep_id
    if not isinstance(resolved_sweep, str) or not resolved_sweep.strip():
        raise FlowBridgeError("invalid_sweep_id", "sweep_id must be a non-empty string")
    failures: list[dict[str, Any]] = []
    for case_id in sorted(records):
        record = records[case_id]
        input_sha = _input_sha_from_sources(
            record, fit_by_id=fit_by_id, input_sha256_by_case=mapping
        )
        failures.append(
            {
                "case_id": case_id,
                "defect_class": record["failure_class"],
                "input_sha256": input_sha,
                "binary_sha256": record["binary_sha256"],
                "contract_sha256": record["contract_sha256"],
            }
        )
    return {
        "schema_version": FIT_EVIDENCE_SCHEMA_VERSION,
        "sweep_id": resolved_sweep,
        "failures": failures,
    }


bridge_failure_record_set_to_fit_evidence = failure_record_set_to_fit_evidence
loop_fit_evidence_from_failure_record_set = failure_record_set_to_fit_evidence


# ---------------------------------------------------------------------------
# C. SE-03 loop result / critic record -> SE-01 handoff (pre-gate and post-gate)
# ---------------------------------------------------------------------------

_LOOP_PROPOSAL_KEYS = frozenset({"schema_version", "proposal_id", "hypotheses", "routes"})
_LOOP_HYPOTHESIS_REQUIRED_KEYS = frozenset(
    {"id", "defect_class", "precondition", "behavior_change", "evidence"}
)
_LOOP_HYPOTHESIS_KEYS = _LOOP_HYPOTHESIS_REQUIRED_KEYS | frozenset(
    {"binary_sha256", "contract_sha256"}
)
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
_CRITIC_ALLOWED_KEYS = _CRITIC_REQUIRED_KEYS | frozenset({"output"})
_CRITIC_AUTHORITY = "critic_advisory_not_verifier"
_CRITIC_VISIBLE_INPUTS = ["proposal", "fit_evidence"]
_CRITIC_JUDGE_MARKERS = ("offline", "permissive", "demo")
_JUDGE_KEYS = frozenset({"judge_id", "judge_version", "prompt_sha256", "mode"})
_POSTGATE_REQUIRED_KEYS = frozenset(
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
_POSTGATE_EXTRA_KEYS = frozenset(
    {
        "critic_output",
        "critic_outputs",
        "proposal",
        "fit_evidence",
        "gate_called",
        "merge_called",
        "ledger_changed",
        "merged",
        "gate_proposal",
        "gate",
    }
)
_PREGATE_REQUIRED_KEYS = frozenset(
    {
        "schema_version",
        "status",
        "proposal_id",
        "proposal_sha256",
        "fit_evidence_sha256",
        "proposal",
        "fit_evidence",
        "critic_records",
        "merged",
        "merge_record",
        "stages",
        "gate_deferred",
        "gate_called",
        "merge_called",
        "accepted",
        "rejected",
        "ledger_written",
        "base_ledger_revision",
        "judge",
        "demo_only",
        "gate_proposal",
    }
)
_PREGATE_EXTRA_KEYS = frozenset(
    {
        "critic_output",
        "critic_outputs",
        "provenance",
        "participation",
        "reason",
        "reasons",
    }
)
_PREGATE_ALLOWED_KEYS = _PREGATE_REQUIRED_KEYS | _PREGATE_EXTRA_KEYS
_POSTGATE_ALLOWED_KEYS = _POSTGATE_REQUIRED_KEYS | _POSTGATE_EXTRA_KEYS
_PREGATE_STAGES = ["propose", "critic", "merge"]
_POSTGATE_FORBIDDEN_MARKERS = (
    "gate_deferred",
    "status",
    "base_ledger_revision",
    "ledger_written",
    "rejected",
    "merge_record",
)
_GATE_PROPOSAL_KEYS = frozenset({"schema_version", "proposal_id", "hypotheses", "routes"})
_GATE_HYP_REQUIRED_KEYS = frozenset(
    {
        "id",
        "defect_class",
        "precondition",
        "behavior_change",
        "evidence",
        "status",
        "binary_sha256",
        "contract_sha256",
    }
)
_MERGE_RECORD_REQUIRED_KEYS = frozenset(
    {"called", "ok", "merged_sha256", "active_skill_ids", "archived_skill_ids"}
)
_PREGATE_PROVENANCE_REQUIRED_KEYS = frozenset(
    {
        "proposal_sha256",
        "fit_evidence_sha256",
        "merged_sha256",
        "gate_proposal_sha256",
        "gate_proposal_id",
        "source_ids",
        "evidence_union",
        "signature_sha256",
        "skill_signature_sha256",
        "active_skill_ids",
        "archived_skill_ids",
    }
)
_PREGATE_PROVENANCE_KEYS = _PREGATE_PROVENANCE_REQUIRED_KEYS


def _validate_fit_evidence_doc(
    fit_evidence: Any,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    mapping = _require_mapping(fit_evidence, "bad_fit_evidence", "fit_evidence")
    _scan_forbidden_keys(
        mapping, B_FORBIDDEN_KEY_TOKENS, "fit_evidence", forbidden_code="forbidden_fit_key"
    )
    _require_exact_keys(
        mapping,
        FIT_EVIDENCE_KEYS,
        FIT_EVIDENCE_KEYS,
        "bad_fit_evidence",
        "fit_evidence",
    )
    if mapping["schema_version"] != 1 or not _is_int(mapping["schema_version"]):
        raise FlowBridgeError("bad_fit_evidence", "fit_evidence.schema_version must be numeric 1")
    if not isinstance(mapping["sweep_id"], str):
        raise FlowBridgeError("bad_fit_evidence", "fit_evidence.sweep_id must be a string")
    failures = mapping["failures"]
    if not isinstance(failures, list) or not failures:
        raise FlowBridgeError("bad_fit_evidence", "fit_evidence.failures must be a non-empty list")
    fit_map: dict[str, dict[str, Any]] = {}
    for index, raw in enumerate(failures):
        label = f"fit_evidence.failures[{index}]"
        row = _require_mapping(raw, "bad_fit_evidence", label)
        _scan_forbidden_keys(row, B_FORBIDDEN_KEY_TOKENS, label, forbidden_code="forbidden_fit_key")
        unknown = set(row) - _FIT_ROW_ALLOWED_KEYS
        if unknown:
            raise FlowBridgeError(
                "bad_fit_evidence", f"{label} has unexpected keys: " + ", ".join(sorted(unknown))
            )
        case_id = row.get("case_id")
        defect_class = row.get("defect_class")
        input_sha = row.get("input_sha256")
        if not isinstance(case_id, str) or not case_id or len(case_id) > 256:
            raise FlowBridgeError("bad_fit_evidence", f"{label}.case_id invalid")
        if not isinstance(defect_class, str) or not defect_class.strip():
            raise FlowBridgeError("bad_fit_evidence", f"{label}.defect_class invalid")
        if not isinstance(input_sha, str) or not input_sha.strip():
            raise FlowBridgeError("bad_fit_evidence", f"{label}.input_sha256 missing")
        binary_sha = row.get("binary_sha256")
        contract_sha = row.get("contract_sha256")
        if binary_sha is not None and not _is_sha256(binary_sha):
            raise FlowBridgeError("bad_fit_evidence", f"{label}.binary_sha256 invalid")
        if contract_sha is not None and not _is_sha256(contract_sha):
            raise FlowBridgeError("bad_fit_evidence", f"{label}.contract_sha256 invalid")
        if (binary_sha is None) != (contract_sha is None):
            raise FlowBridgeError(
                "bad_fit_evidence",
                f"{label} must provide both binary_sha256 and contract_sha256",
            )
        if case_id in fit_map:
            raise FlowBridgeError("bad_fit_evidence", f"duplicate fit failure case {case_id}")
        fit_map[case_id] = {
            "defect_class": defect_class,
            "binary_sha256": binary_sha,
            "contract_sha256": contract_sha,
        }
    return copy.deepcopy(dict(mapping)), fit_map


def _derive_hypothesis_scopes(
    hypotheses: list[dict[str, Any]],
    fit_map: dict[str, dict[str, Any]],
    *,
    label: str,
    require_declared: bool,
) -> dict[str, dict[str, str]]:
    scopes: dict[str, dict[str, str]] = {}
    for hypothesis in hypotheses:
        hypothesis_id = hypothesis["id"]
        if hypothesis_id in scopes:
            raise FlowBridgeError(
                "bad_loop_proposal", f"{label}: duplicate hypothesis id {hypothesis_id}"
            )
        declared_binary = hypothesis.get("binary_sha256")
        declared_contract = hypothesis.get("contract_sha256")
        if (declared_binary is None) != (declared_contract is None):
            raise FlowBridgeError(
                "invalid_hypothesis_scope",
                f"{label}: hypothesis {hypothesis_id} must declare binary/contract scope",
            )
        if declared_binary is not None and (
            not _is_sha256(declared_binary) or not _is_sha256(declared_contract)
        ):
            raise FlowBridgeError(
                "invalid_hypothesis_scope",
                f"{label}: hypothesis {hypothesis_id} scope must be 64 lowercase hex",
            )
        if require_declared and declared_binary is None:
            raise FlowBridgeError(
                "missing_hypothesis_scope",
                f"{label}: hypothesis {hypothesis_id} must declare binary/contract scope",
            )
        evidence = hypothesis["evidence"]
        if not evidence:
            raise FlowBridgeError(
                "ungrounded_evidence", f"{label}: hypothesis {hypothesis_id} cites no fit evidence"
            )
        cited: set[tuple[str, str]] = set()
        for item in evidence:
            row = fit_map.get(item)
            if row is None:
                raise FlowBridgeError(
                    "ungrounded_evidence",
                    f"{label}: hypothesis {hypothesis_id} cites case {item} not in fit evidence",
                )
            if row["defect_class"] != hypothesis["defect_class"]:
                raise FlowBridgeError(
                    "contradictory_evidence",
                    f"{label}: case {item} defect_class {row['defect_class']!r} does not match "
                    f"hypothesis {hypothesis_id} defect_class {hypothesis['defect_class']!r}",
                )
            binary_sha = row.get("binary_sha256")
            contract_sha = row.get("contract_sha256")
            if binary_sha is None or contract_sha is None:
                raise FlowBridgeError(
                    "missing_fit_scope",
                    f"{label}: cited case {item} has no binary_sha256/contract_sha256 scope",
                )
            cited.add((binary_sha, contract_sha))
        if len(cited) != 1:
            raise FlowBridgeError(
                "scope_conflict",
                f"{label}: hypothesis {hypothesis_id} cites multiple binary/contract scopes",
            )
        scope = next(iter(cited))
        if declared_binary is not None and (declared_binary, declared_contract) != scope:
            raise FlowBridgeError(
                "scope_mismatch",
                f"{label}: hypothesis {hypothesis_id} declared scope mismatches fit scope",
            )
        scopes[hypothesis_id] = {
            "binary_sha256": scope[0],
            "contract_sha256": scope[1],
        }
    return scopes


def _validate_loop_proposal(
    proposal: Any,
    *,
    fit_map: dict[str, dict[str, Any]] | None = None,
    require_scope: bool = False,
) -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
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
        raise FlowBridgeError("bad_loop_proposal", "loop_proposal.hypotheses must be non-empty")
    clean_hypotheses: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(hypotheses):
        label = f"loop_proposal.hypotheses[{index}]"
        h = _require_mapping(raw, "bad_loop_proposal", label)
        _scan_forbidden_keys(h, B_FORBIDDEN_KEY_TOKENS, label, forbidden_code="forbidden_key")
        _scan_forbidden_text(h, label)
        missing = sorted(_LOOP_HYPOTHESIS_REQUIRED_KEYS - set(h))
        if missing:
            raise FlowBridgeError(
                "bad_loop_proposal", f"{label} is missing keys: " + ", ".join(missing)
            )
        unknown_h = sorted(set(h) - _LOOP_HYPOTHESIS_KEYS)
        if unknown_h:
            raise FlowBridgeError(
                "bad_loop_proposal",
                f"{label} has unexpected keys: " + ", ".join(unknown_h),
            )
        hypothesis_id = h["id"]
        if not isinstance(hypothesis_id, str) or not HYPOTHESIS_ID_PATTERN.fullmatch(hypothesis_id):
            raise FlowBridgeError("bad_loop_proposal", f"{label}.id invalid")
        if hypothesis_id in seen:
            raise FlowBridgeError("bad_loop_proposal", f"duplicate hypothesis id {hypothesis_id}")
        seen.add(hypothesis_id)
        for field in ("defect_class", "precondition", "behavior_change"):
            _require_str(h[field], "bad_loop_proposal", f"{label}.{field}")
        evidence = h["evidence"]
        if (
            not isinstance(evidence, list)
            or not evidence
            or any(not isinstance(item, str) or not item for item in evidence)
        ):
            raise FlowBridgeError(
                "bad_loop_proposal", f"{label}.evidence must be a non-empty list of strings"
            )
        if len(set(evidence)) != len(evidence):
            raise FlowBridgeError("bad_loop_proposal", f"{label}.evidence has duplicates")
        for field in ("binary_sha256", "contract_sha256"):
            if field in h and not _is_sha256(h[field]):
                raise FlowBridgeError(
                    "bad_loop_proposal", f"{label}.{field} must be 64 lowercase hex"
                )
        if ("binary_sha256" in h) != ("contract_sha256" in h):
            raise FlowBridgeError(
                "bad_loop_proposal",
                f"{label} must declare both binary_sha256 and contract_sha256 or neither",
            )
        clean_hypotheses.append(copy.deepcopy(dict(h)))
    clean: dict[str, Any] = {
        "schema_version": LOOP_PROPOSAL_SCHEMA_VERSION,
        "proposal_id": proposal_id,
        "hypotheses": clean_hypotheses,
    }
    if "routes" in mapping:
        clean["routes"] = copy.deepcopy(mapping["routes"])
    scopes: dict[str, dict[str, str]] = {}
    if fit_map is not None:
        scopes = _derive_hypothesis_scopes(
            clean_hypotheses,
            fit_map,
            label="loop_proposal",
            require_declared=require_scope,
        )
    return clean, scopes


def _validate_judge_block(judge: Any) -> dict[str, Any]:
    mapping = _require_mapping(judge, "bad_judge", "judge")
    _scan_forbidden_keys(mapping, B_FORBIDDEN_KEY_TOKENS, "judge", forbidden_code="forbidden_key")
    _require_exact_keys(mapping, _JUDGE_KEYS, _JUDGE_KEYS, "bad_judge", "judge")
    for field in ("judge_id", "judge_version", "prompt_sha256", "mode"):
        _require_str(mapping[field], "bad_judge", f"judge.{field}")
    if mapping["mode"] != "production":
        raise FlowBridgeError("demo_judge_rejected", "judge.mode must be production")
    identity = (mapping["judge_id"] + " " + mapping["judge_version"]).lower()
    if any(marker in identity for marker in _CRITIC_JUDGE_MARKERS):
        raise FlowBridgeError(
            "demo_judge_rejected", "offline/permissive/demo judge identity is not allowed"
        )
    if not _is_sha256(mapping["prompt_sha256"]):
        raise FlowBridgeError("bad_judge", "judge.prompt_sha256 must be 64 lowercase hex")
    return copy.deepcopy(dict(mapping))


def _validate_gate_proposal(
    gate_proposal: Any, fit_map: dict[str, dict[str, Any]]
) -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
    mapping = _require_mapping(gate_proposal, "bad_gate_proposal", "gate_proposal")
    _scan_forbidden_keys(
        mapping, B_FORBIDDEN_KEY_TOKENS, "gate_proposal", forbidden_code="forbidden_key"
    )
    _scan_forbidden_text(mapping, "gate_proposal")
    unknown = set(mapping) - _GATE_PROPOSAL_KEYS
    if unknown:
        raise FlowBridgeError(
            "bad_gate_proposal",
            "gate_proposal has unexpected keys: " + ", ".join(sorted(unknown)),
        )
    if mapping.get("schema_version") != LOOP_PROPOSAL_SCHEMA_VERSION or not _is_int(
        mapping.get("schema_version")
    ):
        raise FlowBridgeError("bad_gate_proposal", "gate_proposal.schema_version must be numeric 1")
    proposal_id = _require_str(
        mapping.get("proposal_id"), "bad_gate_proposal", "gate_proposal.proposal_id"
    )
    if not LOOP_PROPOSAL_ID_PATTERN.fullmatch(proposal_id):
        raise FlowBridgeError("bad_gate_proposal", "gate_proposal.proposal_id invalid")
    if "routes" in mapping and not isinstance(mapping["routes"], list):
        raise FlowBridgeError("bad_gate_proposal", "gate_proposal.routes must be a list")
    hypotheses = mapping.get("hypotheses")
    if not isinstance(hypotheses, list) or not hypotheses:
        raise FlowBridgeError("bad_gate_proposal", "gate_proposal.hypotheses must be non-empty")
    clean_hypotheses: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(hypotheses):
        label = f"gate_proposal.hypotheses[{index}]"
        h = _require_mapping(raw, "bad_gate_proposal", label)
        _scan_forbidden_keys(h, B_FORBIDDEN_KEY_TOKENS, label, forbidden_code="forbidden_key")
        _scan_forbidden_text(h, label)
        missing = sorted(_GATE_HYP_REQUIRED_KEYS - set(h))
        if missing:
            raise FlowBridgeError(
                "bad_gate_proposal", f"{label} is missing keys: " + ", ".join(missing)
            )
        if h["status"] != "active":
            raise FlowBridgeError(
                "bad_gate_proposal",
                f"{label}.status must be active (pre-gate ready gate skills must be active)",
            )
        hypothesis_id = h["id"]
        if not isinstance(hypothesis_id, str) or not HYPOTHESIS_ID_PATTERN.fullmatch(hypothesis_id):
            raise FlowBridgeError("bad_gate_proposal", f"{label}.id invalid")
        if hypothesis_id in seen:
            raise FlowBridgeError(
                "bad_gate_proposal", f"duplicate gate hypothesis id {hypothesis_id}"
            )
        seen.add(hypothesis_id)
        for field in ("defect_class", "precondition", "behavior_change"):
            _require_str(h[field], "bad_gate_proposal", f"{label}.{field}")
        evidence = h["evidence"]
        if (
            not isinstance(evidence, list)
            or not evidence
            or any(not isinstance(item, str) or not item for item in evidence)
        ):
            raise FlowBridgeError(
                "bad_gate_proposal", f"{label}.evidence must be a non-empty list of strings"
            )
        for field in ("binary_sha256", "contract_sha256"):
            if not _is_sha256(h[field]):
                raise FlowBridgeError(
                    "bad_gate_proposal", f"{label}.{field} must be 64 lowercase hex"
                )
        clean_hypotheses.append(copy.deepcopy(dict(h)))
    scopes = _derive_hypothesis_scopes(
        clean_hypotheses,
        fit_map,
        label="gate_proposal",
        require_declared=True,
    )
    clean: dict[str, Any] = {
        "schema_version": LOOP_PROPOSAL_SCHEMA_VERSION,
        "proposal_id": proposal_id,
        "hypotheses": clean_hypotheses,
    }
    if "routes" in mapping:
        clean["routes"] = copy.deepcopy(mapping["routes"])
    return clean, scopes


def _validate_merged_and_record(
    merged: Any,
    merge_record: Any,
    gate_proposal: dict[str, Any],
    gate_scopes: dict[str, dict[str, str]],
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    merged_doc = _require_mapping(merged, "bad_merged", "merged")
    _scan_forbidden_keys(
        merged_doc, B_FORBIDDEN_KEY_TOKENS, "merged", forbidden_code="forbidden_key"
    )
    unknown = set(merged_doc) - {"schema_version", "skills", "stats"}
    if unknown:
        raise FlowBridgeError(
            "bad_merged", "merged has unexpected keys: " + ", ".join(sorted(unknown))
        )
    if merged_doc.get("schema_version") != 1 or not _is_int(merged_doc.get("schema_version")):
        raise FlowBridgeError("bad_merged", "merged.schema_version must be numeric 1")
    skills = merged_doc.get("skills")
    if not isinstance(skills, list) or not skills:
        raise FlowBridgeError("bad_merged", "merged.skills must be a non-empty list")
    active_ids: list[str] = []
    archived_ids: list[str] = []
    active_by_id: dict[str, dict[str, Any]] = {}
    for index, raw in enumerate(skills):
        label = f"merged.skills[{index}]"
        skill = _require_mapping(raw, "bad_merged", label)
        _scan_forbidden_keys(skill, B_FORBIDDEN_KEY_TOKENS, label, forbidden_code="forbidden_key")
        skill_id = skill.get("id")
        status = skill.get("status")
        if not isinstance(skill_id, str) or not skill_id:
            raise FlowBridgeError("bad_merged", f"{label}.id invalid")
        if status not in ("active", "archived"):
            raise FlowBridgeError("bad_merged", f"{label}.status invalid")
        if status == "active":
            for field in ("binary_sha256", "contract_sha256"):
                if not _is_sha256(skill.get(field)):
                    raise FlowBridgeError(
                        "bad_merged", f"{label}.{field} is required for active merged skills"
                    )
            active_ids.append(skill_id)
            active_by_id[skill_id] = skill
        else:
            archived_ids.append(skill_id)
    if len(set(active_ids)) != len(active_ids) or len(set(archived_ids)) != len(archived_ids):
        raise FlowBridgeError("bad_merged", "merged skills contain duplicate ids")
    gate_ids = [h["id"] for h in gate_proposal["hypotheses"]]
    if sorted(gate_ids) != sorted(active_ids):
        raise FlowBridgeError(
            "bad_gate_proposal",
            "gate_proposal hypotheses must be exactly the active merged skills",
        )
    for hypothesis in gate_proposal["hypotheses"]:
        skill = active_by_id[hypothesis["id"]]
        for field in (
            "defect_class",
            "precondition",
            "behavior_change",
            "evidence",
            "binary_sha256",
            "contract_sha256",
        ):
            if skill.get(field) != hypothesis.get(field):
                raise FlowBridgeError(
                    "bad_gate_proposal",
                    "gate hypothesis field does not match active merged skill",
                )
        expected_scope = gate_scopes[hypothesis["id"]]
        if (
            skill.get("binary_sha256") != expected_scope["binary_sha256"]
            or skill.get("contract_sha256") != expected_scope["contract_sha256"]
        ):
            raise FlowBridgeError(
                "scope_mismatch", f"merged active skill {hypothesis['id']} scope mismatch"
            )
    record = _require_mapping(merge_record, "bad_merge_record", "merge_record")
    _scan_forbidden_keys(
        record, B_FORBIDDEN_KEY_TOKENS, "merge_record", forbidden_code="forbidden_key"
    )
    missing = sorted(_MERGE_RECORD_REQUIRED_KEYS - set(record))
    if missing:
        raise FlowBridgeError(
            "bad_merge_record", "merge_record missing keys: " + ", ".join(missing)
        )
    unknown_record = set(record) - (_MERGE_RECORD_REQUIRED_KEYS | {"stats"})
    if unknown_record:
        raise FlowBridgeError(
            "bad_merge_record",
            "merge_record has unexpected keys: " + ", ".join(sorted(unknown_record)),
        )
    if record["called"] is not True or record["ok"] is not True:
        raise FlowBridgeError(
            "bad_merge_record", "pre-gate ready result requires merge called=true, ok=true"
        )
    if record["merged_sha256"] != _sha256_json(merged_doc):
        raise FlowBridgeError("bad_merge_record", "merge_record.merged_sha256 mismatch")
    if record["active_skill_ids"] != sorted(active_ids):
        raise FlowBridgeError("bad_merge_record", "merge_record.active_skill_ids mismatch")
    if record["archived_skill_ids"] != sorted(archived_ids):
        raise FlowBridgeError("bad_merge_record", "merge_record.archived_skill_ids mismatch")
    if "stats" in record and record["stats"] != merged_doc.get("stats"):
        raise FlowBridgeError("bad_merge_record", "merge_record.stats mismatch")
    return copy.deepcopy(dict(merged_doc)), copy.deepcopy(dict(record)), skills


def _validate_pregate_provenance(
    provenance: Any,
    *,
    proposal_sha256: str,
    fit_evidence_sha256: str,
    merged: dict[str, Any],
    gate_proposal: dict[str, Any],
    merged_skills: list[dict[str, Any]],
) -> dict[str, Any]:
    mapping = _require_mapping(provenance, "bad_provenance", "provenance")
    _scan_forbidden_keys(
        mapping, B_FORBIDDEN_KEY_TOKENS, "provenance", forbidden_code="forbidden_key"
    )
    unknown = sorted(set(mapping) - _PREGATE_PROVENANCE_KEYS)
    if unknown:
        raise FlowBridgeError(
            "bad_provenance", "provenance has unexpected keys: " + ", ".join(unknown)
        )
    missing = sorted(_PREGATE_PROVENANCE_REQUIRED_KEYS - set(mapping))
    if missing:
        raise FlowBridgeError("bad_provenance", "provenance missing keys: " + ", ".join(missing))
    if mapping["proposal_sha256"] != proposal_sha256:
        raise FlowBridgeError("bad_provenance", "provenance.proposal_sha256 mismatch")
    if mapping["fit_evidence_sha256"] != fit_evidence_sha256:
        raise FlowBridgeError("bad_provenance", "provenance.fit_evidence_sha256 mismatch")
    if mapping["merged_sha256"] != _sha256_json(merged):
        raise FlowBridgeError("bad_provenance", "provenance.merged_sha256 mismatch")
    gate_sha = _sha256_json(gate_proposal)
    if mapping["gate_proposal_sha256"] != gate_sha:
        raise FlowBridgeError("bad_provenance", "provenance.gate_proposal_sha256 mismatch")
    if mapping["gate_proposal_id"] != gate_proposal["proposal_id"]:
        raise FlowBridgeError("bad_provenance", "provenance.gate_proposal_id mismatch")

    active_ids: list[str] = []
    archived_ids: list[str] = []
    signature_map: dict[str, str] = {}
    source_ids: set[str] = set()
    evidence_union: set[str] = set()
    for index, raw_skill in enumerate(merged_skills):
        label = f"merged.skills[{index}]"
        skill = _require_mapping(raw_skill, "bad_provenance", label)
        skill_id = skill.get("id")
        if not isinstance(skill_id, str) or not skill_id:
            raise FlowBridgeError("bad_provenance", f"{label}.id invalid")
        if skill_id in signature_map:
            raise FlowBridgeError("bad_provenance", "merged skills contain duplicate ids")
        signature = skill.get("signature_sha256")
        if not _is_sha256(signature):
            raise FlowBridgeError(
                "bad_provenance", f"{label}.signature_sha256 must be 64 lowercase hex"
            )
        signature_map[skill_id] = signature
        status = skill.get("status")
        if status == "active":
            active_ids.append(skill_id)
        elif status == "archived":
            archived_ids.append(skill_id)
        else:
            raise FlowBridgeError("bad_provenance", f"{label}.status invalid")
        raw_sources = skill.get("source_ids")
        if raw_sources is not None:
            if not isinstance(raw_sources, list) or any(
                not isinstance(source, str) or not source for source in raw_sources
            ):
                raise FlowBridgeError("bad_provenance", f"{label}.source_ids invalid")
            source_ids.update(raw_sources)
        raw_evidence = skill.get("evidence")
        if raw_evidence is not None:
            if not isinstance(raw_evidence, list) or any(
                not isinstance(item, str) or not item for item in raw_evidence
            ):
                raise FlowBridgeError("bad_provenance", f"{label}.evidence invalid")
            evidence_union.update(raw_evidence)

    def _require_sorted_list(field: str, expected: list[str]) -> None:
        value = mapping[field]
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise FlowBridgeError("bad_provenance", f"provenance.{field} must be a list of strings")
        if value != expected:
            raise FlowBridgeError("bad_provenance", f"provenance.{field} mismatch")

    _require_sorted_list("active_skill_ids", sorted(active_ids))
    _require_sorted_list("archived_skill_ids", sorted(archived_ids))
    _require_sorted_list("source_ids", sorted(source_ids))
    _require_sorted_list("evidence_union", sorted(evidence_union))
    for sig_field in ("signature_sha256", "skill_signature_sha256"):
        signatures = mapping[sig_field]
        if not isinstance(signatures, dict) or any(
            not isinstance(skill_id, str) or not _is_sha256(digest)
            for skill_id, digest in signatures.items()
        ):
            raise FlowBridgeError(
                "bad_provenance",
                f"provenance.{sig_field} must map skill ids to 64 lowercase hex",
            )
        if signatures != signature_map:
            raise FlowBridgeError("bad_provenance", f"provenance.{sig_field} mismatch")
    if mapping["signature_sha256"] != mapping["skill_signature_sha256"]:
        raise FlowBridgeError("bad_provenance", "provenance signature alias mismatch")
    return copy.deepcopy(dict(mapping))


def _put_raw_output(
    per_record: list[Any],
    index: int,
    value: Any,
    source: str,
    record_ids: list[str | None],
) -> None:
    if value is None:
        return
    try:
        digest = _sha256_json(value)
    except (TypeError, ValueError) as exc:
        raise FlowBridgeError("bad_critic_output", f"{source} is not canonical JSON") from exc
    if per_record[index] is not None:
        if _sha256_json(per_record[index]) != digest:
            raise FlowBridgeError(
                "critic_output_conflict",
                f"conflicting raw critic outputs for record #{index} ({source})",
            )
    per_record[index] = copy.deepcopy(value)


def _apply_multi_outputs(
    source: Any,
    per_record: list[Any],
    record_ids: list[str | None],
    label: str,
) -> None:
    if source is None:
        return
    count = len(per_record)
    if isinstance(source, (list, tuple)):
        if len(source) != count:
            raise FlowBridgeError(
                "bad_critic_output", f"{label} must contain exactly {count} raw outputs"
            )
        for index, value in enumerate(source):
            _put_raw_output(per_record, index, value, label, record_ids)
        return
    if isinstance(source, Mapping):
        if count == 1 and ("ok" in source or "reason" in source):
            _put_raw_output(per_record, 0, dict(source), label, record_ids)
            return
        if any(not isinstance(rid, str) for rid in record_ids):
            raise FlowBridgeError(
                "bad_critic_output", f"{label} mapping requires valid critic record_id values"
            )
        if set(source.keys()) != set(record_ids):
            raise FlowBridgeError(
                "bad_critic_output", f"{label} mapping keys must be exactly the critic record ids"
            )
        for index, rid in enumerate(record_ids):
            assert rid is not None
            _put_raw_output(per_record, index, source[rid], label, record_ids)
        return
    raise FlowBridgeError(
        "bad_critic_output", f"{label} must be a list or a mapping keyed by record_id"
    )


def _resolve_critic_outputs(
    records: list[Any],
    *,
    loop_result: Mapping[str, Any],
    critic_output: Any,
    critic_outputs: Any,
) -> list[Any]:
    count = len(records)
    record_ids = [
        record.get("record_id") if isinstance(record, Mapping) else None for record in records
    ]
    per_record: list[Any] = [None] * count
    for index, record in enumerate(records):
        if isinstance(record, Mapping) and "output" in record and record.get("output") is not None:
            _put_raw_output(per_record, index, record["output"], "critic_record.output", record_ids)
    if critic_output is not None:
        if count != 1:
            raise FlowBridgeError(
                "bad_critic_output",
                "critic_output is only valid for a single critic record; use critic_outputs",
            )
        _put_raw_output(per_record, 0, critic_output, "critic_output", record_ids)
    _apply_multi_outputs(critic_outputs, per_record, record_ids, "critic_outputs")
    if "critic_output" in loop_result and loop_result.get("critic_output") is not None:
        if count != 1:
            raise FlowBridgeError(
                "bad_critic_output",
                "loop_result.critic_output is only valid for a single critic record",
            )
        _put_raw_output(
            per_record, 0, loop_result["critic_output"], "loop_result.critic_output", record_ids
        )
    if "critic_outputs" in loop_result and loop_result.get("critic_outputs") is not None:
        _apply_multi_outputs(
            loop_result["critic_outputs"], per_record, record_ids, "loop_result.critic_outputs"
        )
    for index, value in enumerate(per_record):
        if value is None:
            rid = record_ids[index] if index < len(record_ids) else None
            raise FlowBridgeError(
                "missing_critic_output",
                f"raw critic output is required for critic record {rid or ('#' + str(index))} "
                "(embedded record.output or explicit critic_output/critic_outputs)",
            )
    return per_record


def _validate_critic_record(
    record: Any,
    index: int,
    *,
    proposal: dict[str, Any],
    fit_evidence: dict[str, Any],
    raw_output: Any,
    judge_block: dict[str, Any],
) -> tuple[dict[str, Any], str]:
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
    missing = sorted(_CRITIC_REQUIRED_KEYS - set(mapping))
    if missing:
        raise FlowBridgeError("bad_critic_record", f"{label} missing keys: " + ", ".join(missing))
    unknown = sorted(set(mapping) - _CRITIC_ALLOWED_KEYS)
    if unknown:
        raise FlowBridgeError(
            "bad_critic_record", f"{label} has unexpected keys: " + ", ".join(unknown)
        )
    if mapping["schema_version"] != 1 or not _is_int(mapping["schema_version"]):
        raise FlowBridgeError("bad_critic_record", f"{label}.schema_version must be numeric 1")
    if mapping["mode"] != "production":
        raise FlowBridgeError(
            "demo_judge_rejected", f"{label}.mode must be production (got {mapping['mode']!r})"
        )
    judge_id = _require_str(mapping["judge_id"], "bad_critic_record", f"{label}.judge_id")
    judge_version = _require_str(
        mapping["judge_version"], "bad_critic_record", f"{label}.judge_version"
    )
    identity = (judge_id + " " + judge_version).lower()
    if any(marker in identity for marker in _CRITIC_JUDGE_MARKERS):
        raise FlowBridgeError(
            "demo_judge_rejected",
            f"{label} uses an offline/permissive/demo judge identity: {judge_id}",
        )
    for field in ("judge_id", "judge_version", "prompt_sha256", "mode"):
        if mapping[field] != judge_block[field]:
            raise FlowBridgeError(
                "critic_judge_mismatch",
                f"{label}.{field} does not match the loop result judge block",
            )
    for field in (
        "proposal_sha256",
        "prompt_sha256",
        "fit_evidence_sha256",
        "input_sha256",
        "output_sha256",
    ):
        if not _is_sha256(mapping[field]):
            raise FlowBridgeError("bad_critic_record", f"{label}.{field} must be 64 lowercase hex")
    if not _is_sha256(mapping["record_id"]):
        raise FlowBridgeError("bad_critic_record", f"{label}.record_id must be 64 lowercase hex")
    if mapping["sealed_visible"] is not False:
        raise FlowBridgeError("critic_sealed_visible", f"{label}.sealed_visible must be false")
    if mapping["visible_inputs"] != _CRITIC_VISIBLE_INPUTS:
        raise FlowBridgeError(
            "bad_critic_record",
            f"{label}.visible_inputs must be exactly {_CRITIC_VISIBLE_INPUTS}",
        )
    if mapping["authority"] != _CRITIC_AUTHORITY:
        raise FlowBridgeError(
            "critic_authority_invalid",
            f"{label}.authority must be {_CRITIC_AUTHORITY!r}",
        )
    if mapping["judge_called"] is not True:
        raise FlowBridgeError(
            "critic_not_called",
            f"{label}.judge_called must be true for approved handoff critic records",
        )
    verdict = mapping["verdict"]
    if not isinstance(verdict, Mapping) or set(verdict) != {"ok", "reason", "stage"}:
        raise FlowBridgeError("bad_critic_record", f"{label}.verdict must have ok/reason/stage")
    if type(verdict.get("ok")) is not bool:
        raise FlowBridgeError("bad_critic_record", f"{label}.verdict.ok must be boolean")
    if not isinstance(verdict.get("reason"), str) or not verdict["reason"]:
        raise FlowBridgeError("bad_critic_record", f"{label}.verdict.reason invalid")
    if verdict.get("stage") != "judge":
        raise FlowBridgeError(
            "bad_critic_record",
            f"{label}.verdict.stage must be judge for an approved judged record",
        )
    if verdict["ok"] is not True:
        raise FlowBridgeError(
            "critic_verdict_not_approved",
            f"{label}.verdict.ok is false: {verdict['reason']}",
        )
    if mapping["proposal_id"] != proposal["proposal_id"]:
        raise FlowBridgeError(
            "critic_record_proposal_id_mismatch",
            f"{label}.proposal_id does not match proposal",
        )
    expected_proposal = _sha256_json(proposal)
    expected_fit = _sha256_json(fit_evidence)
    expected_input = _sha256_json({"proposal": proposal, "fit_evidence": fit_evidence})
    for field, expected in (
        ("proposal_sha256", expected_proposal),
        ("fit_evidence_sha256", expected_fit),
        ("input_sha256", expected_input),
    ):
        if mapping[field] != expected:
            raise FlowBridgeError(
                "critic_hash_mismatch",
                f"{label}.{field} does not match the supplied proposal/fit evidence",
            )
    body = {key: mapping[key] for key in _CRITIC_REQUIRED_KEYS if key != "record_id"}
    expected_record_id = _sha256_json(body)
    if mapping["record_id"] != expected_record_id:
        raise FlowBridgeError(
            "critic_record_id_mismatch",
            f"{label}.record_id is not the canonical record id over the record body",
        )
    try:
        canonical_raw = _canonical_json(raw_output)
        raw_doc = json.loads(canonical_raw)
    except (TypeError, ValueError) as exc:
        raise FlowBridgeError("bad_critic_output", f"{label} raw output is not JSON") from exc
    if not isinstance(raw_doc, dict):
        raise FlowBridgeError("bad_critic_output", f"{label} raw output must be an object")
    raw_ok = raw_doc.get("ok")
    raw_reason = raw_doc.get("reason")
    if type(raw_ok) is not bool:
        raise FlowBridgeError("bad_critic_output", f"{label} raw output ok must be boolean")
    if not isinstance(raw_reason, str) or not raw_reason:
        raise FlowBridgeError(
            "bad_critic_output", f"{label} raw output reason must be non-empty string"
        )
    if raw_ok is not True:
        raise FlowBridgeError(
            "critic_verdict_not_approved",
            f"{label} raw output verdict is not approved: {raw_reason}",
        )
    _scan_forbidden_text(raw_doc, f"{label}.output")
    raw_sha = _sha256_json(raw_doc)
    if mapping["output_sha256"] != raw_sha:
        raise FlowBridgeError(
            "critic_output_hash_mismatch",
            f"{label}.output_sha256 does not match the raw critic output",
        )
    expected_verdict = {"ok": raw_ok, "reason": raw_reason, "stage": "judge"}
    if dict(verdict) != expected_verdict:
        raise FlowBridgeError(
            "critic_verdict_mismatch",
            f"{label}.verdict does not match the verified raw judge output",
        )
    clean = copy.deepcopy(dict(mapping))
    clean["output"] = copy.deepcopy(raw_doc)
    return clean, raw_sha


def _validate_critic_records(
    records: Any,
    *,
    loop_result: Mapping[str, Any],
    proposal: dict[str, Any],
    fit_evidence: dict[str, Any],
    judge_block: dict[str, Any],
    critic_output: Any,
    critic_outputs: Any,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    if not isinstance(records, list) or not records:
        raise FlowBridgeError("bad_loop_result", "critic_records must be a non-empty list")
    raw_outputs = _resolve_critic_outputs(
        records,
        loop_result=loop_result,
        critic_output=critic_output,
        critic_outputs=critic_outputs,
    )
    clean_records: list[dict[str, Any]] = []
    output_hashes: dict[str, str] = {}
    for index, record in enumerate(records):
        clean, raw_sha = _validate_critic_record(
            record,
            index,
            proposal=proposal,
            fit_evidence=fit_evidence,
            raw_output=raw_outputs[index],
            judge_block=judge_block,
        )
        clean_records.append(clean)
        output_hashes[clean["record_id"]] = raw_sha
    for index, clean in enumerate(clean_records):
        if index == 0:
            continue
        if clean["record_id"] in {r["record_id"] for r in clean_records[:index]}:
            raise FlowBridgeError("bad_loop_result", "duplicate critic record_id")
    return clean_records, output_hashes


def _resolve_proposal_and_fit(
    result: Mapping[str, Any],
    proposal_arg: Any,
    fit_arg: Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    embedded_prop = result.get("proposal")
    if proposal_arg is not None and embedded_prop is not None:
        if _sha256_json(proposal_arg) != _sha256_json(embedded_prop):
            raise FlowBridgeError(
                "proposal_mismatch", "explicit proposal differs from loop_result.proposal"
            )
    proposal = proposal_arg if proposal_arg is not None else embedded_prop
    if proposal is None:
        raise FlowBridgeError("missing_proposal", "proposal is required for handoff validation")
    embedded_fit = result.get("fit_evidence")
    if fit_arg is not None and embedded_fit is not None:
        if _sha256_json(fit_arg) != _sha256_json(embedded_fit):
            raise FlowBridgeError(
                "fit_evidence_mismatch",
                "explicit fit_evidence differs from loop_result.fit_evidence",
            )
    fit_evidence = fit_arg if fit_arg is not None else embedded_fit
    if fit_evidence is None:
        raise FlowBridgeError(
            "missing_fit_evidence",
            "fit_evidence is required to verify proposal/critic hashes and scope",
        )
    return proposal, fit_evidence


def _post_gate_handoff(
    result: Mapping[str, Any],
    proposal_arg: Any,
    fit_arg: Any,
    *,
    critic_output: Any,
    critic_outputs: Any,
) -> dict[str, Any]:
    pre_markers = [key for key in _POSTGATE_FORBIDDEN_MARKERS if key in result]
    if pre_markers:
        raise FlowBridgeError(
            "mode_mismatch",
            "post-gate handoff received pre-gate markers: " + ", ".join(sorted(pre_markers)),
        )
    missing = sorted(_POSTGATE_REQUIRED_KEYS - set(result))
    if missing:
        raise FlowBridgeError("bad_loop_result", "loop_result missing keys: " + ", ".join(missing))
    unknown = sorted(set(result) - _POSTGATE_ALLOWED_KEYS)
    if unknown:
        raise FlowBridgeError(
            "bad_loop_result", "post-gate loop_result has unexpected keys: " + ", ".join(unknown)
        )
    if result["schema_version"] != 1 or not _is_int(result["schema_version"]):
        raise FlowBridgeError("bad_loop_result", "loop_result.schema_version must be numeric 1")
    proposal, fit_evidence = _resolve_proposal_and_fit(result, proposal_arg, fit_arg)
    fit_doc, fit_map = _validate_fit_evidence_doc(fit_evidence)
    proposal_doc, scopes = _validate_loop_proposal(proposal, fit_map=fit_map)
    proposal_sha = _sha256_json(proposal_doc)
    fit_sha = _sha256_json(fit_doc)
    if result["proposal_id"] != proposal_doc["proposal_id"]:
        raise FlowBridgeError(
            "proposal_id_mismatch", "loop_result.proposal_id does not match proposal"
        )
    if result["proposal_sha256"] != proposal_sha:
        raise FlowBridgeError("proposal_sha256_mismatch", "loop_result.proposal_sha256 mismatch")
    if result["fit_evidence_sha256"] != fit_sha:
        raise FlowBridgeError(
            "fit_evidence_sha256_mismatch", "loop_result.fit_evidence_sha256 mismatch"
        )
    if result["demo_only"] is not False:
        raise FlowBridgeError(
            "demo_judge_rejected", "post-gate handoff rejects demo-only loop results"
        )
    if not isinstance(result["accepted"], bool):
        raise FlowBridgeError("bad_loop_result", "loop_result.accepted must be boolean")
    stages = result["stages"]
    if not isinstance(stages, list) or not all(isinstance(item, str) for item in stages):
        raise FlowBridgeError("bad_loop_result", "loop_result.stages must be a list of strings")
    if "propose" in stages:
        raise FlowBridgeError(
            "mode_mismatch", "post-gate loop result stages must not include propose"
        )
    if not isinstance(result["decisions"], list):
        raise FlowBridgeError("bad_loop_result", "loop_result.decisions must be a list")
    if not _is_int(result["revision"]):
        raise FlowBridgeError("bad_loop_result", "loop_result.revision must be an integer")
    if not isinstance(result["ledger"], Mapping):
        raise FlowBridgeError("bad_loop_result", "loop_result.ledger must be an object")
    judge_block = _validate_judge_block(result["judge"])
    clean_records, output_hashes = _validate_critic_records(
        result["critic_records"],
        loop_result=result,
        proposal=proposal_doc,
        fit_evidence=fit_doc,
        judge_block=judge_block,
        critic_output=critic_output,
        critic_outputs=critic_outputs,
    )
    gate_proposal = None
    gate_scopes: dict[str, dict[str, str]] = {}
    if result.get("gate_proposal") is not None:
        gate_proposal, gate_scopes = _validate_gate_proposal(result["gate_proposal"], fit_map)
    ledger = result["ledger"]
    handoff = {
        "schema_version": SE01_HANDOFF_SCHEMA_VERSION,
        "handoff_mode": "post_gate",
        "gate_deferred": False,
        "proposal": copy.deepcopy(proposal_doc),
        "proposal_id": result["proposal_id"],
        "proposal_sha256": result["proposal_sha256"],
        "fit_evidence": copy.deepcopy(fit_doc),
        "fit_evidence_sha256": result["fit_evidence_sha256"],
        "loop_result_sha256": _sha256_json(dict(result)),
        "accepted": result["accepted"],
        "demo_only": False,
        "stages": list(stages),
        "judge": copy.deepcopy(judge_block),
        "critic_records": clean_records,
        "critic_output_verified": True,
        "critic_output_sha256_by_record_id": output_hashes,
        "scope_bindings": scopes,
        "decisions": copy.deepcopy(result["decisions"]),
        "ledger_revision": result["revision"],
        "ledger_sha256": _sha256_json(ledger),
        "handoff_note": (
            "SE-01 post-gate handoff metadata only; #489 orchestrate_gate still requires six gate "
            "manifests plus independent verifier evidence and is the sole ledger writer. This "
            "helper validates raw critic output and scope bindings and does not make a loop result "
            "directly executable by SE-01."
        ),
    }
    if gate_proposal is not None:
        handoff["gate_proposal"] = gate_proposal
        handoff["gate_proposal_sha256"] = _sha256_json(gate_proposal)
        handoff["gate_scope_bindings"] = gate_scopes
    return handoff


def _pre_gate_handoff(
    result: Mapping[str, Any],
    proposal_arg: Any,
    fit_arg: Any,
    *,
    critic_output: Any,
    critic_outputs: Any,
) -> dict[str, Any]:
    post_markers = [
        key
        for key in (
            "decisions",
            "revision",
            "ledger",
            "gate",
            "gate_result",
            "gate_payload",
            "ledger_changed",
        )
        if key in result
    ]
    if post_markers:
        raise FlowBridgeError(
            "mode_mismatch",
            "pre-gate handoff received post-gate markers: " + ", ".join(sorted(post_markers)),
        )
    missing = sorted(_PREGATE_REQUIRED_KEYS - set(result))
    if missing:
        raise FlowBridgeError(
            "bad_loop_result", "pre-gate loop_result missing keys: " + ", ".join(missing)
        )
    unknown = sorted(set(result) - _PREGATE_ALLOWED_KEYS)
    if unknown:
        raise FlowBridgeError(
            "bad_loop_result", "pre-gate loop_result has unexpected keys: " + ", ".join(unknown)
        )
    if result["schema_version"] != 1 or not _is_int(result["schema_version"]):
        raise FlowBridgeError("bad_loop_result", "loop_result.schema_version must be numeric 1")
    if result["gate_deferred"] is not True or result["gate_called"] is not False:
        raise FlowBridgeError(
            "mode_mismatch", "pre-gate result must set gate_deferred=true and gate_called=false"
        )
    if result["ledger_written"] is not False:
        raise FlowBridgeError("mode_mismatch", "pre-gate result must set ledger_written=false")
    if result["accepted"] is not False or result["rejected"] is not False:
        raise FlowBridgeError(
            "bad_pregate_result", "pre-gate ready result must have accepted=false, rejected=false"
        )
    if result["merge_called"] is not True:
        raise FlowBridgeError(
            "bad_pregate_result", "pre-gate ready result must have merge_called=true"
        )
    if result["status"] != "pre_gate_ready":
        raise FlowBridgeError(
            "bad_pregate_result",
            "handoff requires status=pre_gate_ready (got " + str(result["status"]) + ")",
        )
    if result["stages"] != _PREGATE_STAGES:
        raise FlowBridgeError(
            "bad_pregate_result",
            "pre-gate result stages must be exactly " + str(_PREGATE_STAGES),
        )
    if not _is_int(result["base_ledger_revision"]) or result["base_ledger_revision"] < 0:
        raise FlowBridgeError(
            "bad_pregate_result", "base_ledger_revision must be a non-negative integer"
        )
    if result["demo_only"] is not False:
        raise FlowBridgeError(
            "demo_judge_rejected", "pre-gate handoff rejects demo-only loop results"
        )
    proposal, fit_evidence = _resolve_proposal_and_fit(result, proposal_arg, fit_arg)
    fit_doc, fit_map = _validate_fit_evidence_doc(fit_evidence)
    proposal_doc, scopes = _validate_loop_proposal(proposal, fit_map=fit_map)
    proposal_sha = _sha256_json(proposal_doc)
    fit_sha = _sha256_json(fit_doc)
    if result["proposal_id"] != proposal_doc["proposal_id"]:
        raise FlowBridgeError(
            "proposal_id_mismatch", "loop_result.proposal_id does not match proposal"
        )
    if result["proposal_sha256"] != proposal_sha:
        raise FlowBridgeError("proposal_sha256_mismatch", "loop_result.proposal_sha256 mismatch")
    if result["fit_evidence_sha256"] != fit_sha:
        raise FlowBridgeError(
            "fit_evidence_sha256_mismatch", "loop_result.fit_evidence_sha256 mismatch"
        )
    judge_block = _validate_judge_block(result["judge"])
    gate_proposal, gate_scopes = _validate_gate_proposal(result["gate_proposal"], fit_map)
    merged, merge_record, merged_skills = _validate_merged_and_record(
        result["merged"], result["merge_record"], gate_proposal, gate_scopes
    )
    provenance = None
    if "provenance" in result:
        provenance = _validate_pregate_provenance(
            result["provenance"],
            proposal_sha256=proposal_sha,
            fit_evidence_sha256=fit_sha,
            merged=merged,
            gate_proposal=gate_proposal,
            merged_skills=merged_skills,
        )
    participation = None
    if "participation" in result and result["participation"] is not None:
        participation = _require_mapping(
            result["participation"], "bad_pregate_result", "participation"
        )
        _scan_forbidden_keys(
            participation,
            B_FORBIDDEN_KEY_TOKENS,
            "participation",
            forbidden_code="forbidden_key",
        )
        participation = copy.deepcopy(dict(participation))
    clean_records, output_hashes = _validate_critic_records(
        result["critic_records"],
        loop_result=result,
        proposal=proposal_doc,
        fit_evidence=fit_doc,
        judge_block=judge_block,
        critic_output=critic_output,
        critic_outputs=critic_outputs,
    )
    handoff: dict[str, Any] = {
        "schema_version": SE01_HANDOFF_SCHEMA_VERSION,
        "handoff_mode": "pre_gate",
        "gate_deferred": True,
        "gate_called": False,
        "ledger_written": False,
        "status": "pre_gate_ready",
        "proposal": copy.deepcopy(proposal_doc),
        "proposal_id": result["proposal_id"],
        "proposal_sha256": result["proposal_sha256"],
        "fit_evidence": copy.deepcopy(fit_doc),
        "fit_evidence_sha256": result["fit_evidence_sha256"],
        "gate_proposal": gate_proposal,
        "gate_proposal_sha256": _sha256_json(gate_proposal),
        "merged": merged,
        "merge_record": merge_record,
        "base_ledger_revision": result["base_ledger_revision"],
        "merge_called": True,
        "accepted": False,
        "rejected": False,
        "stages": list(result["stages"]),
        "loop_result_sha256": _sha256_json(dict(result)),
        "judge": copy.deepcopy(judge_block),
        "demo_only": False,
        "critic_records": clean_records,
        "critic_output_verified": True,
        "critic_output_sha256_by_record_id": output_hashes,
        "scope_bindings": scopes,
        "gate_scope_bindings": gate_scopes,
        "provenance": provenance,
        "participation": participation,
        "handoff_note": (
            "SE-03B pre-gate handoff metadata only; gate is deferred and no ledger was written. "
            "#497 SE-01B bridge remains the live gate/ledger path and still requires six gate "
            "manifests plus independent verifier evidence. This helper does not run gate or write "
            "a ledger; it rejects pre-gate/post-gate shape mixing."
        ),
    }
    for optional_key in ("reason", "reasons"):
        if optional_key in result:
            handoff[optional_key] = copy.deepcopy(result[optional_key])
    return handoff


def loop_result_to_se01_handoff(
    loop_result: Any,
    proposal: Any = None,
    *,
    fit_evidence: Any = None,
    critic_output: Any = None,
    critic_outputs: Any = None,
) -> dict[str, Any]:
    """SE-03 loop result/critic record -> SE-01 handoff (pre-gate or post-gate).

    Supports two strictly separated shapes:
    - SE-03B pre-gate result (gate_deferred=true, status=pre_gate_ready, stages
      propose/critic/merge, merged/merge_record/gate_proposal/base_ledger_revision;
      no decisions/ledger/revision requirements); returns handoff_mode=pre_gate.
    - #484 post-gate result (accepted/decisions/revision/ledger); returns
      handoff_mode=post_gate. Pre-gate/post-gate markers must not be mixed.

    Critic records must be production, approved, judge_called=true, canonical
    record_id/hashes matching proposal+fit evidence, sealed_visible=false,
    advisory authority, and backed by verified raw judge output (record.output
    or explicit critic_output/critic_outputs). Demo/permissive judges, fake or
    recomputed ids, tampered hashes and missing raw output fail closed.
    Hypotheses may carry binary_sha256/contract_sha256 scope; cited fit
    evidence rows must have recorded scope and all match the declared scope.
    Gate proposal active skills and merged active skills require scope and must
    match the recorded fit scope. This is metadata only; it does not execute
    #489 orchestrate_gate or write a ledger.
    """
    result = _require_mapping(loop_result, "bad_loop_result", "loop_result")
    has_gate_deferred = "gate_deferred" in result
    pre_markers = [
        key
        for key in (
            "status",
            "base_ledger_revision",
            "ledger_written",
            "merge_record",
            "provenance",
            "rejected",
        )
        if key in result
    ]
    post_markers = [key for key in ("decisions", "revision", "ledger") if key in result]
    if has_gate_deferred:
        if result.get("gate_deferred") is not True:
            raise FlowBridgeError(
                "mode_mismatch", "gate_deferred is present but not true; pre/post-gate mismatch"
            )
        if (
            post_markers
            or any(
                key in result for key in ("gate", "gate_result", "gate_payload", "ledger_changed")
            )
            or result.get("accepted") is True
        ):
            raise FlowBridgeError(
                "mode_mismatch",
                "pre-gate result contains post-gate fields (decisions/ledger/gate/accepted)",
            )
        return _pre_gate_handoff(
            result,
            proposal,
            fit_evidence,
            critic_output=critic_output,
            critic_outputs=critic_outputs,
        )
    if pre_markers:
        raise FlowBridgeError(
            "mode_mismatch",
            "pre-gate markers present without gate_deferred=true; refuses pre/post-gate mismatch",
        )
    if post_markers:
        return _post_gate_handoff(
            result,
            proposal,
            fit_evidence,
            critic_output=critic_output,
            critic_outputs=critic_outputs,
        )
    raise FlowBridgeError(
        "bad_loop_result",
        "cannot determine pre-gate vs post-gate shape (no gate_deferred and no post-gate markers)",
    )
