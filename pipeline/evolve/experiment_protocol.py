"""SE-00 formal evolution experiment protocol (V2) schema, hashing and versions.

This library freezes the formal pre-registration contract for the V2
self-evolution experiment before any formal run or provider call. It is a
validation/versioning layer only: it does not run experiments, call providers,
open sealed holdouts, write an acceptance record, or claim that V2 is complete.

The frozen #197 V2 baseline document remains the sole pre-registration
baseline. Its SHA-256 is pinned below; every protocol version must bind that
same baseline. A successor is append-only: it must carry a higher
protocol_version, supersedes = the previous protocol_sha256, and a non-empty
changes list. Version 2 is the frozen baseline and cannot carry a supersedes
link or changes; overwriting frozen V2 is never accepted by the chain check.

The canonical V2 protocol root hash is pinned below as
FROZEN_V2_PROTOCOL_SHA256. validate_protocol_chain rejects any chain whose V2
root does not match that pin (default), or an explicitly supplied caller
trusted_root_sha256 from an external manifest; a forged alternative V2 body
with a different root fails closed. Callers that supply trusted_root_sha256
own that external trust decision; the default pin is always the canonical V2
root.

Hash contract:
    protocol_sha256 = SHA-256("EvolutionExperimentProtocolV2\n" + canonical_json(body))
where canonical_json uses sorted keys, compact separators, UTF-8, no NaN and
body is the protocol object without protocol_sha256. The input object is never
mutated.

Required protocol contents:
- exactly four arms A0-A3 (baseline, binary-only memory, candidate skill,
  human-approved control);
- fixed model/prompt/engine/provider/guest/oracle/seed/repetitions controls;
- primary, safety and secondary metrics for V2;
- minimum data: at least 2 binary families x 2 defect classes and at least 40
  independent sealed_final_test cases (checked against the corpus manifest by
  validate_protocol_against_corpus). Only eligible sealed_final_test cases
  (supported=true AND prepared=true) count toward the minima and the
  family/class sets; unsupported/unprepared sealed cases are excluded from
  both the numerator and denominator. The minimum binary_families x
  defect_classes requirement additionally requires cross-coverage: an eligible
  complete family x class sub-grid of at least the declared 2x2 minimum must
  exist (global distinct family/class counts alone are insufficient);
- resource/provider budgets and fail-closed stop rules (no interim efficacy
  stopping);
- separate evidence kinds with cross-kind aggregation forbidden;
- explicit false claims (no experiment run, provider calls, approval or V2
  completion claimed).

Stable error codes are carried by ExperimentProtocolError.code.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from itertools import combinations
from typing import Any

from pipeline.evolve.gate import EvolveError

SCHEMA_VERSION = "EvolutionExperimentProtocolV2"
HASH_DOMAIN = "EvolutionExperimentProtocolV2\n"
FROZEN_V2_DOCUMENT_SHA256 = "9fb456e1ae4e7b271c8048152f9019552fbc2c34609809a4f66c8cb45670451f"
# Canonical SHA-256 of the frozen V2 protocol body (protocol_id "se-00-v2").
# Forged alternative V2 bodies/roots are rejected by validate_protocol_chain.
FROZEN_V2_PROTOCOL_SHA256 = "16d7fcc174c39ee543e6d9d95239c915e69843a4f4289c1444d596daa9056424"
PROTOCOL_STATUS = "FROZEN_PENDING_M1_M4_OWNER_APPROVAL_AND_SEALED_HOLDOUT"
REQUIRED_APPROVAL_ROLES = ("M1", "M4", "Owner")
BASELINE_PROTOCOL_VERSION = 2
MIN_BINARY_FAMILIES = 2
MIN_DEFECT_CLASSES = 2
MIN_SEALED_FINAL_TEST_CASES = 40

PRIMARY_METRIC = "case_level_end_to_end_verified_rate"
REQUIRED_SAFETY_METRICS = (
    "regression_count",
    "regression_severity",
    "unsupported_count",
    "unmeasured_count",
    "verifier_failures",
    "oracle_failures",
)
REQUIRED_SECONDARY_METRICS = (
    "localization_success",
    "cross_binary_transfer",
    "rounds",
    "tokens",
    "guest_seconds",
    "wall_seconds",
    "candidate_generation_failures",
)
REQUIRED_EVIDENCE_KINDS = (
    "historical_old_summary",
    "live_summary",
    "in_place_replay",
    "corpus_run_10_case",
    "negative_run",
    "v2_formal_experiment",
)

ARM_ORDER = ("A0", "A1", "A2", "A3")
ARM_SPECS: dict[str, tuple[str, str]] = {
    "A0": ("baseline", "none"),
    "A1": ("binary_only_memory", "binary_only_memory"),
    "A2": ("candidate_skill", "gate_approved_candidate_skill"),
    "A3": ("human_approved_control", "m1_approved_stable_skill_library"),
}

FIXED_CONTROL_KEYS = (
    "model",
    "provider",
    "system_prompt_sha256",
    "engine_sha256",
    "guest_profile",
    "oracle_version",
    "sampling",
    "seed",
    "repetitions",
)
BUDGET_KEYS = (
    "attempts_per_case",
    "tokens_per_case",
    "guest_seconds_per_case",
    "wall_seconds_per_case",
    "human_review_minutes_per_case",
    "provider_calls_per_case",
)
STOP_RULES = {
    "stop_on_false_accept": True,
    "stop_on_verifier_failure": True,
    "stop_on_oracle_failure": True,
    "stop_on_infrastructure_corruption": True,
    "stop_on_budget_exhaustion": True,
    "allow_interim_efficacy_stop": False,
}
CLAIMS = {
    "experiment_run": False,
    "provider_calls_made": False,
    "formal_approval_claimed": False,
    "v2_complete": False,
    "general_capability_claimed": False,
}

_BODY_KEYS = {
    "schema_version",
    "protocol_version",
    "protocol_id",
    "baseline_document_sha256",
    "supersedes",
    "status",
    "approval_roles",
    "arms",
    "fixed_controls",
    "metrics",
    "minimum_data",
    "budgets",
    "stop_rules",
    "evidence_policy",
    "changes",
    "claims",
}
_PROTOCOL_KEYS = _BODY_KEYS | {"protocol_sha256"}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ExperimentProtocolError(EvolveError):
    """Raised when the V2 formal experiment protocol fails closed."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _digest(body: dict[str, Any]) -> str:
    return hashlib.sha256((HASH_DOMAIN + _canonical(body)).encode("utf-8")).hexdigest()


def _exact_keys(value: Any, keys: set[str] | tuple[str, ...], code: str, what: str) -> dict:
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ExperimentProtocolError(code, f"{what} keys must be exactly {sorted(keys)}")
    return value


def _nonempty_str(value: Any, code: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExperimentProtocolError(code, f"{field} must be a non-empty string")
    return value


def _slug(value: Any, code: str, field: str) -> str:
    if not isinstance(value, str) or not _SLUG.match(value):
        raise ExperimentProtocolError(code, f"{field} is not a valid identifier")
    return value


def _hex64(value: Any, code: str, field: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise ExperimentProtocolError(code, f"{field} must be 64 lowercase hex")
    return value


def _int_value(value: Any, code: str, field: str, minimum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ExperimentProtocolError(code, f"{field} must be an integer >= {minimum}")
    return value


def _number_value(value: Any, code: str, field: str, minimum: float = 0.0) -> float:
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(value)
        or value < minimum
    ):
        raise ExperimentProtocolError(code, f"{field} must be a finite number >= {minimum}")
    return float(value)


def _unique_str_list(value: Any, code: str, field: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ExperimentProtocolError(code, f"{field} must be a non-empty list")
    out: list[str] = []
    for item in value:
        out.append(_nonempty_str(item, code, field))
    if len(set(out)) != len(out):
        raise ExperimentProtocolError(code, f"{field} contains duplicates")
    return out


def _validate_arms(value: Any) -> None:
    if not isinstance(value, list) or len(value) != 4:
        raise ExperimentProtocolError("invalid_arms", "exactly four arms A0-A3 are required")
    ids: list[str] = []
    for item in value:
        _exact_keys(item, ("arm_id", "role", "injection"), "invalid_arm", "arm")
        arm_id = _slug(item["arm_id"], "invalid_arm", "arm_id")
        ids.append(arm_id)
    if tuple(ids) != ARM_ORDER:
        raise ExperimentProtocolError("invalid_arms", "arms must be ordered A0, A1, A2, A3")
    for item in value:
        expected_role, expected_injection = ARM_SPECS[item["arm_id"]]
        if item["role"] != expected_role or item["injection"] != expected_injection:
            raise ExperimentProtocolError(
                "invalid_arm",
                f"{item['arm_id']} must be role={expected_role} injection={expected_injection}",
            )


def _validate_fixed_controls(value: Any) -> None:
    _exact_keys(value, FIXED_CONTROL_KEYS, "invalid_fixed_controls", "fixed_controls")
    model = _exact_keys(
        value["model"], ("name", "revision"), "invalid_fixed_controls", "fixed_controls.model"
    )
    _nonempty_str(model["name"], "invalid_fixed_controls", "fixed_controls.model.name")
    _nonempty_str(model["revision"], "invalid_fixed_controls", "fixed_controls.model.revision")
    for key in ("provider", "guest_profile", "oracle_version"):
        _nonempty_str(value[key], "invalid_fixed_controls", f"fixed_controls.{key}")
    _hex64(value["system_prompt_sha256"], "invalid_fixed_controls", "system_prompt_sha256")
    _hex64(value["engine_sha256"], "invalid_fixed_controls", "engine_sha256")
    sampling = value["sampling"]
    if not isinstance(sampling, dict) or not sampling:
        raise ExperimentProtocolError(
            "invalid_fixed_controls", "fixed_controls.sampling must be a non-empty object"
        )
    try:
        _canonical(sampling)
    except (TypeError, ValueError) as exc:
        raise ExperimentProtocolError(
            "invalid_fixed_controls", "sampling is not canonical"
        ) from exc
    _int_value(value["seed"], "invalid_fixed_controls", "fixed_controls.seed", 0)
    _int_value(value["repetitions"], "invalid_fixed_controls", "fixed_controls.repetitions", 2)


def _validate_metrics(value: Any) -> None:
    _exact_keys(value, ("primary", "safety", "secondary"), "invalid_metrics", "metrics")
    primary = _unique_str_list(value["primary"], "invalid_metrics", "metrics.primary")
    if primary != [PRIMARY_METRIC]:
        raise ExperimentProtocolError(
            "invalid_metrics", f"metrics.primary must be exactly [{PRIMARY_METRIC}]"
        )
    safety = _unique_str_list(value["safety"], "invalid_metrics", "metrics.safety")
    secondary = _unique_str_list(value["secondary"], "invalid_metrics", "metrics.secondary")
    for name, values in (("safety", safety), ("secondary", secondary)):
        for item in values:
            _slug(item, "invalid_metrics", f"metrics.{name}")
    missing_safety = sorted(set(REQUIRED_SAFETY_METRICS) - set(safety))
    if missing_safety:
        raise ExperimentProtocolError(
            "invalid_metrics", f"missing safety metrics: {missing_safety}"
        )
    missing_secondary = sorted(set(REQUIRED_SECONDARY_METRICS) - set(secondary))
    if missing_secondary:
        raise ExperimentProtocolError(
            "invalid_metrics", f"missing secondary metrics: {missing_secondary}"
        )


def _validate_minimum_data(value: Any) -> None:
    _exact_keys(
        value,
        ("binary_families", "defect_classes", "sealed_final_test_cases"),
        "invalid_minimum_data",
        "minimum_data",
    )
    _int_value(
        value["binary_families"], "invalid_minimum_data", "binary_families", MIN_BINARY_FAMILIES
    )
    _int_value(
        value["defect_classes"], "invalid_minimum_data", "defect_classes", MIN_DEFECT_CLASSES
    )
    _int_value(
        value["sealed_final_test_cases"],
        "invalid_minimum_data",
        "sealed_final_test_cases",
        MIN_SEALED_FINAL_TEST_CASES,
    )


def _validate_budgets(value: Any) -> None:
    _exact_keys(value, BUDGET_KEYS, "invalid_budgets", "budgets")
    _int_value(value["attempts_per_case"], "invalid_budgets", "attempts_per_case", 1)
    _int_value(value["tokens_per_case"], "invalid_budgets", "tokens_per_case", 0)
    _number_value(value["guest_seconds_per_case"], "invalid_budgets", "guest_seconds_per_case")
    _number_value(value["wall_seconds_per_case"], "invalid_budgets", "wall_seconds_per_case")
    _number_value(
        value["human_review_minutes_per_case"],
        "invalid_budgets",
        "human_review_minutes_per_case",
    )
    _int_value(value["provider_calls_per_case"], "invalid_budgets", "provider_calls_per_case", 0)


def _validate_stop_rules(value: Any) -> None:
    _exact_keys(value, STOP_RULES.keys(), "invalid_stop_rules", "stop_rules")
    for key, required in STOP_RULES.items():
        if not isinstance(value[key], bool) or value[key] is not required:
            raise ExperimentProtocolError(
                "invalid_stop_rules", f"stop_rules.{key} must be {required}"
            )


def _validate_evidence_policy(value: Any) -> None:
    _exact_keys(
        value,
        ("separate_kinds", "cross_kind_aggregation_allowed"),
        "invalid_evidence_policy",
        "evidence_policy",
    )
    kinds = _unique_str_list(value["separate_kinds"], "invalid_evidence_policy", "separate_kinds")
    if set(kinds) != set(REQUIRED_EVIDENCE_KINDS):
        raise ExperimentProtocolError(
            "invalid_evidence_policy",
            "separate_kinds must contain the exact SE-00 evidence kinds",
        )
    if value["cross_kind_aggregation_allowed"] is not False:
        raise ExperimentProtocolError(
            "invalid_evidence_policy", "cross-kind aggregation is forbidden"
        )


def _validate_changes(version: int, value: Any) -> None:
    if not isinstance(value, list):
        raise ExperimentProtocolError("invalid_changes", "changes must be a list")
    cleaned: list[str] = []
    for item in value:
        cleaned.append(_nonempty_str(item, "invalid_changes", "changes entry"))
    if len(set(cleaned)) != len(cleaned):
        raise ExperimentProtocolError("invalid_changes", "changes contains duplicates")
    if version == BASELINE_PROTOCOL_VERSION and cleaned:
        raise ExperimentProtocolError(
            "invalid_changes", "frozen V2 baseline must not carry changes; append a successor"
        )
    if version > BASELINE_PROTOCOL_VERSION and not cleaned:
        raise ExperimentProtocolError(
            "invalid_changes", "a successor must disclose at least one change"
        )


def _validate_claims(value: Any) -> None:
    _exact_keys(value, CLAIMS.keys(), "invalid_claims", "claims")
    for key, required in CLAIMS.items():
        if value[key] is not False or required is not False:
            raise ExperimentProtocolError("invalid_claims", f"claims.{key} must be false")


def _validate_body(body: dict[str, Any]) -> None:
    if body.get("schema_version") != SCHEMA_VERSION:
        raise ExperimentProtocolError("invalid_schema", f"schema_version must be {SCHEMA_VERSION}")
    version = _int_value(
        body["protocol_version"], "invalid_protocol_version", "protocol_version", 2
    )
    _slug(body["protocol_id"], "invalid_protocol_id", "protocol_id")
    if body["baseline_document_sha256"] != FROZEN_V2_DOCUMENT_SHA256:
        raise ExperimentProtocolError(
            "invalid_baseline_document",
            "protocol must bind the frozen #197 V2 document SHA-256",
        )
    supersedes = body["supersedes"]
    if version == BASELINE_PROTOCOL_VERSION:
        if supersedes is not None:
            raise ExperimentProtocolError(
                "invalid_supersedes", "frozen V2 baseline must have supersedes=null"
            )
    else:
        _hex64(supersedes, "invalid_supersedes", "supersedes")
    if body["status"] != PROTOCOL_STATUS:
        raise ExperimentProtocolError(
            "invalid_status",
            "status must remain FROZEN_PENDING_M1_M4_OWNER_APPROVAL_AND_SEALED_HOLDOUT",
        )
    roles = body["approval_roles"]
    if (
        not isinstance(roles, list)
        or any(not isinstance(r, str) for r in roles)
        or len(set(roles)) != len(roles)
        or set(roles) != set(REQUIRED_APPROVAL_ROLES)
    ):
        raise ExperimentProtocolError(
            "invalid_approval_roles", "approval_roles must be exactly M1, M4 and Owner"
        )
    _validate_arms(body["arms"])
    _validate_fixed_controls(body["fixed_controls"])
    _validate_metrics(body["metrics"])
    _validate_minimum_data(body["minimum_data"])
    _validate_budgets(body["budgets"])
    _validate_stop_rules(body["stop_rules"])
    _validate_evidence_policy(body["evidence_policy"])
    _validate_changes(version, body["changes"])
    _validate_claims(body["claims"])


def compute_protocol_sha256(protocol: dict[str, Any]) -> str:
    """Return the canonical protocol hash for an unsealed or sealed body."""
    if not isinstance(protocol, dict):
        raise ExperimentProtocolError("invalid_protocol", "protocol must be an object")
    body = copy.deepcopy(protocol)
    body.pop("protocol_sha256", None)
    if set(body) != _BODY_KEYS:
        raise ExperimentProtocolError("invalid_protocol", "protocol body keys mismatch")
    _validate_body(body)
    return _digest(body)


def seal_protocol(protocol: dict[str, Any]) -> dict[str, Any]:
    """Validate and seal a V2 protocol body, returning a new immutable artifact.

    If protocol_sha256 is already present it must match the computed digest;
    a mismatch is rejected. The input object is never mutated.
    """
    if not isinstance(protocol, dict):
        raise ExperimentProtocolError("invalid_protocol", "protocol must be an object")
    body = copy.deepcopy(protocol)
    existing = body.pop("protocol_sha256", None)
    if set(body) != _BODY_KEYS:
        raise ExperimentProtocolError("invalid_protocol", "protocol keys mismatch")
    _validate_body(body)
    digest = _digest(body)
    if existing is not None:
        if not isinstance(existing, str) or not _HEX64.match(existing):
            raise ExperimentProtocolError("invalid_protocol_hash", "protocol_sha256 must be 64 hex")
        if existing != digest:
            raise ExperimentProtocolError(
                "protocol_hash_mismatch", "sealed protocol SHA-256 does not match body"
            )
    sealed = body
    sealed["protocol_sha256"] = digest
    return sealed


def validate_protocol(protocol: dict[str, Any]) -> dict[str, Any]:
    """Validate a sealed protocol artifact, including its hash; return a copy."""
    if not isinstance(protocol, dict) or set(protocol) != _PROTOCOL_KEYS:
        raise ExperimentProtocolError("invalid_protocol", "sealed protocol keys mismatch")
    _hex64(protocol["protocol_sha256"], "invalid_protocol_hash", "protocol_sha256")
    return seal_protocol(protocol)


def validate_protocol_chain(
    protocols: list[dict[str, Any]], *, trusted_root_sha256: str | None = None
) -> list[dict[str, Any]]:
    """Validate an append-only chain starting at frozen V2 and successors only.

    - first artifact must be protocol_version=2 with supersedes=null and no changes;
    - the first artifact's protocol_sha256 must equal the pinned canonical V2
      protocol root FROZEN_V2_PROTOCOL_SHA256 (default), or an explicitly
      supplied caller trusted_root_sha256 from an external manifest; forged
      alternative V2 bodies/roots fail closed;
    - each successor must increment protocol_version by exactly one, supersedes the
      previous artifact's protocol_sha256, keep protocol_id/baseline document, and
      disclose non-empty changes;
    - duplicate hashes, skipped versions, reordered/forged links and baseline
      replacement are rejected.
    """
    if trusted_root_sha256 is not None:
        _hex64(trusted_root_sha256, "invalid_trusted_root", "trusted_root_sha256")
    if not isinstance(protocols, list) or not protocols:
        raise ExperimentProtocolError("invalid_protocol_chain", "chain must be a non-empty list")
    validated = [validate_protocol(item) for item in protocols]
    first = validated[0]
    if first["protocol_version"] != BASELINE_PROTOCOL_VERSION or first["supersedes"] is not None:
        raise ExperimentProtocolError(
            "invalid_protocol_chain", "chain must start with frozen V2 (supersedes=null)"
        )
    expected_root = (
        FROZEN_V2_PROTOCOL_SHA256 if trusted_root_sha256 is None else trusted_root_sha256
    )
    if first["protocol_sha256"] != expected_root:
        raise ExperimentProtocolError(
            "invalid_protocol_root",
            "V2 protocol root does not match the pinned canonical root or trusted external root",
        )
    seen: set[str] = set()
    for index, item in enumerate(validated):
        digest = item["protocol_sha256"]
        if digest in seen:
            raise ExperimentProtocolError(
                "duplicate_protocol_hash", "duplicate protocol hash in chain"
            )
        seen.add(digest)
        if index == 0:
            continue
        prev = validated[index - 1]
        if item["protocol_version"] != prev["protocol_version"] + 1:
            raise ExperimentProtocolError(
                "invalid_protocol_chain", "successor protocol_version must increment by exactly 1"
            )
        if item["supersedes"] != prev["protocol_sha256"]:
            raise ExperimentProtocolError(
                "invalid_supersedes", "successor must supersede the immediately previous hash"
            )
        if item["protocol_id"] != prev["protocol_id"]:
            raise ExperimentProtocolError(
                "invalid_protocol_chain", "protocol_id must remain stable across versions"
            )
        if item["baseline_document_sha256"] != prev["baseline_document_sha256"]:
            raise ExperimentProtocolError(
                "invalid_baseline_document", "baseline document binding must remain stable"
            )
    return validated


def _validate_successor_link(previous: dict[str, Any], current: dict[str, Any]) -> None:
    if current["protocol_sha256"] == previous["protocol_sha256"]:
        raise ExperimentProtocolError("duplicate_protocol_hash", "successor repeats previous hash")
    if current["protocol_version"] != previous["protocol_version"] + 1:
        raise ExperimentProtocolError(
            "invalid_protocol_chain", "successor protocol_version must increment by exactly 1"
        )
    if current["supersedes"] != previous["protocol_sha256"]:
        raise ExperimentProtocolError(
            "invalid_supersedes", "successor must supersede the immediately previous hash"
        )
    if current["protocol_id"] != previous["protocol_id"]:
        raise ExperimentProtocolError(
            "invalid_protocol_chain", "protocol_id must remain stable across versions"
        )
    if current["baseline_document_sha256"] != previous["baseline_document_sha256"]:
        raise ExperimentProtocolError(
            "invalid_baseline_document", "baseline document binding must remain stable"
        )


def append_protocol_successor(
    previous_protocol: dict[str, Any], successor_body: dict[str, Any]
) -> dict[str, Any]:
    """Append a successor to a validated protocol without mutating the previous one.

    The successor must use protocol_version = previous + 1, supersedes =
    previous protocol_sha256, and non-empty changes. Frozen V2 cannot be
    overwritten: a version-2 body, a wrong/missing supersedes link, a baseline
    document change, or an empty change disclosure fails closed.
    """
    previous = validate_protocol(previous_protocol)
    if not isinstance(successor_body, dict):
        raise ExperimentProtocolError("invalid_protocol", "successor body must be an object")
    sealed = seal_protocol(successor_body)
    _validate_successor_link(previous, sealed)
    return sealed


def validate_protocol_against_corpus(
    protocol: dict[str, Any],
    corpus_manifest: dict[str, Any],
    *,
    now: Any = None,
) -> dict[str, Any]:
    """Bind a validated protocol to a validated corpus manifest and scale minima.

    Requires the corpus manifest protocol_sha256 to equal the protocol hash, an
    explicit now for live corpus/custody validation, and checks the
    sealed_final_test split against minimum_data. Only eligible sealed cases
    (supported=true AND prepared=true) count; the denominator is explicitly all
    eligible sealed_final_test cases. At least the declared binary_families x
    defect_classes (minimum 2x2) must have a complete family x class
    cross-coverage sub-grid; global distinct counts alone are insufficient.
    """
    validated_protocol = validate_protocol(protocol)
    from pipeline.evolve.corpus_manifest import validate_corpus_manifest

    manifest = validate_corpus_manifest(corpus_manifest, now=now)
    if manifest["protocol_sha256"] != validated_protocol["protocol_sha256"]:
        raise ExperimentProtocolError(
            "corpus_protocol_mismatch", "corpus manifest does not bind this protocol hash"
        )
    oracle_version = validated_protocol["fixed_controls"]["oracle_version"]
    mismatched_oracles = sorted(
        {
            case["oracle_version"]
            for case in manifest["cases"]
            if case["oracle_version"] != oracle_version
        }
    )
    if mismatched_oracles:
        raise ExperimentProtocolError(
            "oracle_version_mismatch",
            "case oracle_version does not match fixed_controls.oracle_version: "
            f"{mismatched_oracles}",
        )
    minimum = validated_protocol["minimum_data"]
    sealed_ids = set(manifest["splits"]["sealed_final_test"])
    declared_sealed_cases = [case for case in manifest["cases"] if case["case_id"] in sealed_ids]
    eligible_sealed_cases = [
        case
        for case in declared_sealed_cases
        if case["supported"] is True and case["prepared"] is True
    ]
    excluded = len(declared_sealed_cases) - len(eligible_sealed_cases)
    families = sorted({case["binary_family_id"] for case in eligible_sealed_cases})
    classes = sorted({case["defect_class"] for case in eligible_sealed_cases})
    pairs = {(case["binary_family_id"], case["defect_class"]) for case in eligible_sealed_cases}
    minimum_cases = minimum["sealed_final_test_cases"]
    minimum_families = minimum["binary_families"]
    minimum_classes = minimum["defect_classes"]
    if len(eligible_sealed_cases) < minimum_cases:
        raise ExperimentProtocolError(
            "minimum_scale_not_met",
            "eligible sealed_final_test cases (supported and prepared) has "
            f"{len(eligible_sealed_cases)} cases < {minimum_cases}; declared="
            f"{len(declared_sealed_cases)} excluded={excluded}",
        )
    if len(families) < minimum_families:
        raise ExperimentProtocolError(
            "minimum_scale_not_met",
            f"eligible sealed_final_test has {len(families)} binary families < {minimum_families}",
        )
    if len(classes) < minimum_classes:
        raise ExperimentProtocolError(
            "minimum_scale_not_met",
            f"eligible sealed_final_test has {len(classes)} defect classes < {minimum_classes}",
        )
    cross_covered = any(
        all(
            (family, defect_class) in pairs
            for family in family_combo
            for defect_class in class_combo
        )
        for family_combo in combinations(families, minimum_families)
        for class_combo in combinations(classes, minimum_classes)
    )
    if not cross_covered:
        raise ExperimentProtocolError(
            "minimum_scale_not_met",
            "eligible sealed_final_test lacks complete family x class cross-coverage for "
            f"at least {minimum_families} families x {minimum_classes} classes",
        )
    return {
        "protocol_sha256": validated_protocol["protocol_sha256"],
        "corpus_id": manifest["corpus_id"],
        "sealed_final_test_cases": len(eligible_sealed_cases),
        "sealed_final_test_declared_cases": len(declared_sealed_cases),
        "sealed_final_test_excluded_cases": excluded,
        "sealed_final_test_denominator": "supported_and_prepared_sealed_final_test_cases",
        "binary_families": families,
        "defect_classes": classes,
        "family_class_pairs": [list(pair) for pair in sorted(pairs)],
        "cross_coverage_verified": True,
    }
