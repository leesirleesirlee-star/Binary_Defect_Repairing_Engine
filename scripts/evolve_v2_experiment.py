#!/usr/bin/env python3
"""SE-06 V2 four-arm evolution experiment preregistration and validator.

Offline/deterministic harness only. It validates a V2 preregistration, arm run
records and an aggregated report against fixed JSON schemas. It never calls a
model, provider, guest, network or subprocess, never reads provider keys, and
writes no repository file unless an explicit CLI output path is supplied.

The SE-00 protocol/corpus library (in flight) may feed canonical case records
(case_id, family, defect_class, binary_sha256, license), split and custody
documents through these pure JSON functions; this module does not import or
modify that library's files. The V2 prereg validates, it does not fabricate
data: every family, class, license, SHA, run result and sealed target must be
supplied and pass the fail-closed checks below before a report can be built.
The frozen core binds an append-only prereg_version / supersedes_prereg_sha256
chain based on #197 PREREGISTRATION_V2.

**Standalone-of-record vs. binding scope:** this branch (#488) validates only
the canonical frozen #197 baseline identity: protocol_baseline must reference
the real frozen document SHA-256
9fb456e1ae4e7b271c8048152f9019552fbc2c34609809a4f66c8cb45670451f. It has no
canonical SE-00 EvolutionExperimentProtocolV2 / EvolutionCorpusManifestV2
artifact binding or evolve_protocol_sha256 / corpus_manifest_sha256 fields.
The stacked #498 PR adds those required binding fields plus full local
canonical SE-00 protocol/corpus validation (and V2 unlock-event validation);
full protocol/corpus hash binding requires the #488+#498 stack and #488 alone
must not be treated as canonical V2/SE-00 evidence. validate_report requires
the actual raw arm-run documents (runs=... / --runs/--run) and verifies every
report source_runs hash/run_id/key against them; structural-only report
self-consistency is not accepted as verified provenance. Separately, custody
access_log ordering/actor authority and freeze_record_sha256 content are only
schema-validated here (declared hex, not content-verified); raw custody
evidence or the #498 canonical SE-00 binding is required before treating
custody/freeze metadata as proven.

Four arms:
    A0  baseline (no memory, no skill; reference arm)
    A1  binary-only memory
    A2  candidate skill
    A3  human-approved control

Schemas:
    evolve-v2-prereg-v1  fixed model/prompt/provider/budget/guest/oracle,
                         engine_sha, case_sha, seeds, repetitions and stop
                         rules; four arms A0-A3; case records with license;
                         disjoint fit/validation/sealed_final_test split with
                         no family/binary leakage and >=2 families x >=2
                         classes plus >=40 sealed cases; custody record with
                         access log, freeze/expiry fields and at most one
                         sealed unlock event (once, after frozen_at; events are
                         excluded from the frozen core hash). Requires
                         protocol_baseline, prereg_version and append-only
                         supersedes_prereg_sha256.
    evolve-v2-arm-run-v1 one arm x split x seed x repetition record:
                         provider/model metadata, timestamps, sealed unlock
                         binding/expiry (sealed split only), complete per-case
                         results (no denominator drift, cherry-pick or leakage)
                         and bounded totals (per-run budget and stop rules;
                         aggregate experiment budget is checked in the report).
    evolve-v2-report-v1  complete four-arm x three-split x seeds x repetitions
                         aggregate: per-class, macro and micro verified rates,
                         distinct binary count, unsupported/rejected/unmeasured/
                         no_verdict accounting, regression severity, localization,
                         cost/token/guest seconds, retries, confidence intervals,
                         cost per verified repair and deltas vs A0. A complete
                         report requires baseline A0 and exactly one run per
                         (arm, split, seed, repetition); duplicate sealed runs
                         after the single unlock are rejected.

CLI (exit 0 valid, 1 validation failure, 2 input/usage error):
    python scripts/evolve_v2_experiment.py validate-prereg --prereg PREREG.json
    python scripts/evolve_v2_experiment.py validate-run --prereg PREREG.json --run RUN.json
    python scripts/evolve_v2_experiment.py report --prereg PREREG.json --runs DIR --out REPORT.json
    python scripts/evolve_v2_experiment.py validate-report --prereg PREREG.json \
        --report REPORT.json --runs DIR
    (validate-report must be given the raw run documents via --runs DIR or --run FILE;
     it recomputes/verifies source_runs hashes, run_ids and arm/split/seed/repetition keys)

No provider/guest run and no formal acceptance is performed by this harness.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from statistics import NormalDist, stdev
from typing import Any

SCHEMA_PREREG = "evolve-v2-prereg-v1"
SCHEMA_RUN = "evolve-v2-arm-run-v1"
SCHEMA_REPORT = "evolve-v2-report-v1"
PROTOCOL_BASELINE_SHA256 = "9fb456e1ae4e7b271c8048152f9019552fbc2c34609809a4f66c8cb45670451f"
PROTOCOL_BASELINE = "#197 PREREGISTRATION_V2_FROZEN.md SHA-256 " + PROTOCOL_BASELINE_SHA256
STANDALONE_BINDING_NOTE = (
    "standalone baseline-SHA validation only; full SE-00 protocol/corpus hashes "
    "require the #488+#498 stack"
)

ARM_DEFINITIONS: dict[str, dict[str, str]] = {
    "A0": {
        "label": "baseline",
        "description": "A0 baseline: no memory and no candidate skill; reference arm.",
    },
    "A1": {
        "label": "binary-only memory",
        "description": "A1 binary-only memory: frozen binary evidence memory, no candidate skill.",
    },
    "A2": {
        "label": "candidate skill",
        "description": (
            "A2 candidate skill: candidate skill/memory arm under the same fixed conditions."
        ),
    },
    "A3": {
        "label": "human-approved control",
        "description": (
            "A3 human-approved control: human-approved control arm under the same fixed conditions."
        ),
    },
}
ARM_ORDER: tuple[str, ...] = ("A0", "A1", "A2", "A3")
SPLITS: tuple[str, ...] = ("fit", "validation", "sealed_final_test")
SEALED_SPLIT = "sealed_final_test"
STATUSES: tuple[str, ...] = ("verified", "unsupported", "rejected", "unmeasured", "no_verdict")
REGRESSION_SEVERITIES: tuple[str, ...] = ("none", "low", "medium", "high", "critical")
MIN_FAMILIES = 2
MIN_CLASSES = 2
MIN_SEALED_CASES = 40
PRIMARY_ENDPOINT = "verified_rate_micro"
SECONDARY_ENDPOINTS: tuple[str, ...] = (
    "verified_rate_macro",
    "per_class_verified_rate",
    "localization_rate",
    "regression_severity",
    "cost_usd",
    "tokens",
    "guest_seconds",
    "retries",
    "distinct_binary_count",
)

REPORT_NONCLAIMS: tuple[str, ...] = (
    "Offline deterministic aggregation of supplied arm run records only; no provider, "
    "guest, network or subprocess call is made by this harness.",
    "A valid report is not formal acceptance, a Verified/SUPPORTED claim, a Gate PASS, "
    "a Release or a production/trust-root claim.",
    "Counts and rates are copied from the supplied per-case results; PARTIAL, unsupported, "
    "rejected, unmeasured and no_verdict outcomes are never upgraded to verified.",
    "Confidence intervals are descriptive only; no confirmatory p-value or multiplicity "
    "adjustment is claimed by this report.",
)

HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _is_canonical_protocol_baseline(value: Any) -> bool:
    """Accept only references to the real frozen #197 baseline SHA-256.

    Accepted forms: the bare frozen SHA-256, the canonical #197 frozen-document
    label + SHA-256, or a string naming #197/PREREGISTRATION_V2 together with
    the exact frozen SHA-256. Arbitrary self-declared baselines and SHA-less
    shorthand are rejected; full protocol/corpus binding lives in #498.
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    if text == PROTOCOL_BASELINE_SHA256 or text == PROTOCOL_BASELINE:
        return True
    lowered = text.lower()
    return PROTOCOL_BASELINE_SHA256 in text and ("#197" in text or "preregistration_v2" in lowered)


PREREG_FIELDS = (
    "schema",
    "status",
    "experiment_id",
    "protocol_baseline",
    "prereg_version",
    "supersedes_prereg_sha256",
    "arms",
    "analysis_plan",
    "fixed",
    "cases",
    "split",
    "custody",
    "sealed_unlock_events",
)
ANALYSIS_PLAN_FIELDS = (
    "primary_endpoint",
    "secondary_endpoints",
    "baseline_arm",
    "confidence_level",
)
FIXED_FIELDS = (
    "model",
    "prompt",
    "provider",
    "budget",
    "guest",
    "oracle",
    "engine_sha",
    "case_sha",
    "seeds",
    "repetitions",
    "stop_rules",
)
MODEL_FIXED_FIELDS = ("name", "version", "temperature", "top_p")
PROMPT_FIELDS = ("id", "sha256")
PROVIDER_FIXED_FIELDS = ("name", "api_base", "request_timeout_seconds")
BUDGET_FIELDS = ("max_tokens", "max_cost_usd", "max_guest_seconds")
GUEST_FIELDS = ("backend", "image_sha256", "runner_sha256")
ORACLE_FIELDS = ("profile", "sha256")
STOP_RULE_FIELDS = (
    "max_provider_calls",
    "max_retries",
    "max_consecutive_failures",
    "stop_on_budget_exhausted",
    "stop_on_provider_error",
    "stop_on_regression",
)
CASE_FIELDS = ("case_id", "family", "defect_class", "binary_sha256", "license")
SPLIT_FIELDS = SPLITS
CUSTODY_FIELDS = (
    "custodian",
    "storage",
    "sealed_manifest_sha256",
    "frozen_at",
    "freeze_record_sha256",
    "unlock_policy",
    "access_log",
)
ACCESS_LOG_FIELDS = ("actor", "at", "action")
UNLOCK_EVENT_FIELDS = (
    "event_id",
    "unlocked_at",
    "actor",
    "authorization_ref",
    "frozen_prereg_sha256",
    "sealed_manifest_sha256",
    "scope",
    "reason",
    "expires_at",
)
RUN_FIELDS = (
    "schema",
    "experiment_id",
    "prereg_sha256",
    "run_id",
    "arm",
    "split",
    "seed",
    "repetition",
    "started_at",
    "finished_at",
    "engine_sha",
    "case_sha",
    "model",
    "provider",
    "sealed_unlock_event_id",
    "max_consecutive_failures",
    "totals",
    "case_results",
)
MODEL_RUN_FIELDS = ("name", "version")
PROVIDER_RUN_FIELDS = ("name", "api_base", "request_ids")
TOTALS_FIELDS = (
    "tokens",
    "cost_usd",
    "guest_seconds",
    "provider_calls",
    "retries",
    "provider_errors",
)
COST_REPORT_FIELDS = (*TOTALS_FIELDS, "cost_per_verified_repair_usd")
CASE_RESULT_FIELDS = (
    "case_id",
    "family",
    "defect_class",
    "binary_sha256",
    "status",
    "localization",
    "regression_severity",
    "tokens",
    "cost_usd",
    "guest_seconds",
    "provider_calls",
    "retries",
    "provider_error",
)
LOCALIZATION_FIELDS = ("correct",)
METRIC_FIELDS = (
    "total",
    "accounting",
    "per_class",
    "micro_verified_rate",
    "macro_verified_rate",
    "distinct_binary_count",
    "regression_severity",
    "localization",
    "cost",
    "confidence_intervals",
)
ACCOUNTING_FIELDS = (*STATUSES, "total")
PER_CLASS_FIELDS = ("total", "accounting", "verified_rate")
REPORT_FIELDS = (
    "schema",
    "experiment_id",
    "prereg_sha256",
    "engine_sha",
    "case_sha",
    "arms",
    "comparisons",
    "denominator",
    "source_runs",
    "nonclaims",
)
ARM_REPORT_FIELDS = ("label", "description", "splits", "overall")
DENOMINATOR_FIELDS = (
    "total_cases",
    "split_sizes",
    "sealed_target",
    "seeds",
    "repetitions",
    "run_count",
    "families",
    "defect_classes",
    "distinct_binary_count",
)
SOURCE_RUN_FIELDS = ("arm", "split", "seed", "repetition", "run_id", "sha256")


class ExperimentValidationError(ValueError):
    """Raised when a V2 preregistration, run record or report fails validation."""

    def __init__(self, errors: list[dict[str, str]]) -> None:
        self.errors = errors
        summary = "; ".join(
            f"{item.get('code', 'error')} at {item.get('path', '$')}" for item in errors[:8]
        )
        super().__init__(summary or "V2 experiment validation failed")


def _issue(errors: list[dict[str, str]], code: str, path: str, detail: str = "") -> None:
    entry: dict[str, str] = {"code": code, "path": path}
    if detail:
        entry["detail"] = detail
    errors.append(entry)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def prereg_sha256(prereg: dict[str, Any]) -> str:
    """Canonical SHA-256 of the frozen prereg core (excluding unlock events)."""
    core = {key: value for key, value in prereg.items() if key != "sealed_unlock_events"}
    return _sha256_json(core)


def case_sha256(cases: list[dict[str, Any]], split: dict[str, list[str]]) -> str:
    """Canonical binding of all case records and the declared split membership."""
    payload = {
        "cases": sorted(cases, key=lambda item: str(item.get("case_id", ""))),
        "split": {name: sorted(split.get(name, [])) for name in SPLITS},
    }
    return _sha256_json(payload)


def sealed_manifest_sha256(cases: list[dict[str, Any]], split: dict[str, list[str]]) -> str:
    """Canonical binding of the sealed_final_test case records only."""
    sealed_ids = set(split.get(SEALED_SPLIT, []))
    records = sorted(
        (item for item in cases if item.get("case_id") in sealed_ids),
        key=lambda item: str(item.get("case_id", "")),
    )
    return _sha256_json({"split": SEALED_SPLIT, "cases": records})


def _check_object(
    errors: list[dict[str, str]],
    value: Any,
    path: str,
    *,
    required: tuple[str, ...],
    allowed: tuple[str, ...],
) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        _issue(errors, "invalid_type", path, "object required")
        return None
    for key in sorted(set(value) - set(allowed)):
        _issue(errors, "unknown_field", f"{path}.{key}" if path else key)
    for key in required:
        if key not in value:
            _issue(errors, "missing_field", f"{path}.{key}" if path else key)
    return value


def _check_nonempty_str(errors: list[dict[str, str]], value: Any, path: str) -> bool:
    if not isinstance(value, str) or not value.strip():
        _issue(errors, "invalid_type", path, "non-empty string required")
        return False
    return True


def _check_hex(errors: list[dict[str, str]], value: Any, path: str, length: int) -> bool:
    pattern = HEX40 if length == 40 else HEX64
    if not isinstance(value, str) or not pattern.fullmatch(value):
        _issue(errors, "invalid_hex", path, f"expected lowercase {length}-hex")
        return False
    return True


def _check_int(
    errors: list[dict[str, str]],
    value: Any,
    path: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> bool:
    if not _is_int(value):
        _issue(errors, "invalid_type", path, "integer required")
        return False
    if minimum is not None and value < minimum:
        code = "negative_value" if minimum == 0 else "out_of_range"
        _issue(errors, code, path, f"must be >= {minimum}")
        return False
    if maximum is not None and value > maximum:
        _issue(errors, "out_of_range", path, f"must be <= {maximum}")
        return False
    return True


def _check_finite_number(
    errors: list[dict[str, str]],
    value: Any,
    path: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
    exclusive_minimum: bool = False,
) -> bool:
    if not _is_number(value):
        _issue(errors, "invalid_type", path, "number required")
        return False
    if not math.isfinite(float(value)):
        _issue(errors, "non_finite", path, "must be finite")
        return False
    if minimum is not None and (value < minimum or (exclusive_minimum and value == minimum)):
        code = "negative_value" if minimum == 0 else "out_of_range"
        _issue(errors, code, path, f"must be >= {minimum}")
        return False
    if maximum is not None and value > maximum:
        _issue(errors, "out_of_range", path, f"must be <= {maximum}")
        return False
    return True


def _check_bool(errors: list[dict[str, str]], value: Any, path: str) -> bool:
    if not isinstance(value, bool):
        _issue(errors, "invalid_type", path, "boolean required")
        return False
    return True


def _check_timestamp(errors: list[dict[str, str]], value: Any, path: str) -> datetime | None:
    if not isinstance(value, str) or not value:
        _issue(errors, "invalid_type", path, "ISO-8601 timestamp with timezone required")
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        _issue(errors, "invalid_timestamp", path, "invalid ISO-8601 timestamp")
        return None
    if parsed.tzinfo is None:
        _issue(errors, "naive_timestamp", path, "timezone offset is required")
        return None
    return parsed.astimezone(UTC)


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _validate_fixed(errors: list[dict[str, str]], value: Any) -> dict[str, Any] | None:
    fixed = _check_object(errors, value, "fixed", required=FIXED_FIELDS, allowed=FIXED_FIELDS)
    if fixed is None:
        return None
    model = _check_object(
        errors,
        fixed.get("model"),
        "fixed.model",
        required=MODEL_FIXED_FIELDS,
        allowed=MODEL_FIXED_FIELDS,
    )
    if model is not None:
        _check_nonempty_str(errors, model.get("name"), "fixed.model.name")
        _check_nonempty_str(errors, model.get("version"), "fixed.model.version")
        _check_finite_number(
            errors, model.get("temperature"), "fixed.model.temperature", minimum=0.0, maximum=2.0
        )
        _check_finite_number(
            errors, model.get("top_p"), "fixed.model.top_p", minimum=0.0, maximum=1.0
        )
    prompt = _check_object(
        errors, fixed.get("prompt"), "fixed.prompt", required=PROMPT_FIELDS, allowed=PROMPT_FIELDS
    )
    if prompt is not None:
        _check_nonempty_str(errors, prompt.get("id"), "fixed.prompt.id")
        _check_hex(errors, prompt.get("sha256"), "fixed.prompt.sha256", 64)
    provider = _check_object(
        errors,
        fixed.get("provider"),
        "fixed.provider",
        required=PROVIDER_FIXED_FIELDS,
        allowed=PROVIDER_FIXED_FIELDS,
    )
    if provider is not None:
        _check_nonempty_str(errors, provider.get("name"), "fixed.provider.name")
        _check_nonempty_str(errors, provider.get("api_base"), "fixed.provider.api_base")
        _check_finite_number(
            errors,
            provider.get("request_timeout_seconds"),
            "fixed.provider.request_timeout_seconds",
            minimum=0.0,
            exclusive_minimum=True,
        )
    budget = _check_object(
        errors, fixed.get("budget"), "fixed.budget", required=BUDGET_FIELDS, allowed=BUDGET_FIELDS
    )
    if budget is not None:
        _check_int(errors, budget.get("max_tokens"), "fixed.budget.max_tokens", minimum=1)
        _check_finite_number(
            errors, budget.get("max_cost_usd"), "fixed.budget.max_cost_usd", minimum=0.0
        )
        _check_finite_number(
            errors,
            budget.get("max_guest_seconds"),
            "fixed.budget.max_guest_seconds",
            minimum=0.0,
        )
    guest = _check_object(
        errors, fixed.get("guest"), "fixed.guest", required=GUEST_FIELDS, allowed=GUEST_FIELDS
    )
    if guest is not None:
        _check_nonempty_str(errors, guest.get("backend"), "fixed.guest.backend")
        _check_hex(errors, guest.get("image_sha256"), "fixed.guest.image_sha256", 64)
        _check_hex(errors, guest.get("runner_sha256"), "fixed.guest.runner_sha256", 64)
    oracle = _check_object(
        errors, fixed.get("oracle"), "fixed.oracle", required=ORACLE_FIELDS, allowed=ORACLE_FIELDS
    )
    if oracle is not None:
        _check_nonempty_str(errors, oracle.get("profile"), "fixed.oracle.profile")
        _check_hex(errors, oracle.get("sha256"), "fixed.oracle.sha256", 64)
    _check_hex(errors, fixed.get("engine_sha"), "fixed.engine_sha", 40)
    _check_hex(errors, fixed.get("case_sha"), "fixed.case_sha", 64)
    seeds = fixed.get("seeds")
    if not isinstance(seeds, list) or not seeds:
        _issue(errors, "invalid_type", "fixed.seeds", "non-empty list of unique integers required")
    else:
        seen: set[int] = set()
        for index, seed in enumerate(seeds):
            if not _is_int(seed) or seed < 0:
                _issue(errors, "invalid_type", f"fixed.seeds[{index}]", "non-negative integer")
            elif seed in seen:
                _issue(errors, "duplicate_item", f"fixed.seeds[{index}]", "duplicate seed")
            else:
                seen.add(seed)
    _check_int(errors, fixed.get("repetitions"), "fixed.repetitions", minimum=1)
    stop = _check_object(
        errors,
        fixed.get("stop_rules"),
        "fixed.stop_rules",
        required=STOP_RULE_FIELDS,
        allowed=STOP_RULE_FIELDS,
    )
    if stop is not None:
        _check_int(
            errors, stop.get("max_provider_calls"), "fixed.stop_rules.max_provider_calls", minimum=1
        )
        _check_int(errors, stop.get("max_retries"), "fixed.stop_rules.max_retries", minimum=0)
        _check_int(
            errors,
            stop.get("max_consecutive_failures"),
            "fixed.stop_rules.max_consecutive_failures",
            minimum=1,
        )
        for key in (
            "stop_on_budget_exhausted",
            "stop_on_provider_error",
            "stop_on_regression",
        ):
            if stop.get(key) is not True:
                _issue(errors, "stop_rule_required_true", f"fixed.stop_rules.{key}")
    return fixed


def _validate_analysis_plan(errors: list[dict[str, str]], value: Any) -> None:
    plan = _check_object(
        errors,
        value,
        "analysis_plan",
        required=ANALYSIS_PLAN_FIELDS,
        allowed=ANALYSIS_PLAN_FIELDS,
    )
    if plan is None:
        return
    if plan.get("primary_endpoint") != PRIMARY_ENDPOINT:
        _issue(errors, "unsupported_value", "analysis_plan.primary_endpoint")
    secondary = plan.get("secondary_endpoints")
    if not isinstance(secondary, list) or not secondary:
        _issue(
            errors,
            "invalid_type",
            "analysis_plan.secondary_endpoints",
            "non-empty list required",
        )
    else:
        seen: set[str] = set()
        for index, item in enumerate(secondary):
            path = f"analysis_plan.secondary_endpoints[{index}]"
            if not isinstance(item, str) or item not in SECONDARY_ENDPOINTS:
                _issue(errors, "unsupported_value", path)
            elif item in seen:
                _issue(errors, "duplicate_item", path)
            else:
                seen.add(item)
    if plan.get("baseline_arm") != "A0":
        _issue(errors, "unsupported_value", "analysis_plan.baseline_arm")
    _check_finite_number(
        errors,
        plan.get("confidence_level"),
        "analysis_plan.confidence_level",
        minimum=0.5,
        maximum=0.999999,
    )


def _validate_cases(
    errors: list[dict[str, str]], value: Any
) -> tuple[list[dict[str, Any]], bool, dict[str, dict[str, Any]]]:
    if not isinstance(value, list) or not value:
        _issue(errors, "invalid_type", "cases", "non-empty list of case records required")
        return [], False, {}
    ok = True
    cases: list[dict[str, Any]] = []
    case_map: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(value):
        path = f"cases[{index}]"
        obj = _check_object(errors, item, path, required=CASE_FIELDS, allowed=CASE_FIELDS)
        if obj is None:
            ok = False
            continue
        valid = True
        cid = obj.get("case_id")
        if not isinstance(cid, str) or not cid.strip():
            _issue(errors, "invalid_type", f"{path}.case_id", "non-empty string required")
            valid = False
        for key in ("family", "defect_class", "license"):
            if not _check_nonempty_str(errors, obj.get(key), f"{path}.{key}"):
                valid = False
        if not _check_hex(errors, obj.get("binary_sha256"), f"{path}.binary_sha256", 64):
            valid = False
        if not valid:
            ok = False
            continue
        assert isinstance(cid, str)
        if cid in case_map:
            _issue(errors, "duplicate_case", f"{path}.case_id", f"duplicate case {cid}")
            ok = False
            continue
        case_map[cid] = obj
        cases.append(obj)
    return cases, ok, case_map


def _check_minimum_coverage(
    errors: list[dict[str, str]], cases: list[dict[str, Any]], path: str
) -> None:
    families = {str(item.get("family")) for item in cases}
    classes = {str(item.get("defect_class")) for item in cases}
    if len(families) < MIN_FAMILIES:
        _issue(
            errors,
            "insufficient_families",
            path,
            f"need >= {MIN_FAMILIES} distinct families, found {sorted(families)}",
        )
    if len(classes) < MIN_CLASSES:
        _issue(
            errors,
            "insufficient_classes",
            path,
            f"need >= {MIN_CLASSES} distinct defect classes, found {sorted(classes)}",
        )


def _validate_split(
    errors: list[dict[str, str]],
    value: Any,
    case_map: dict[str, dict[str, Any]],
    cases_ok: bool,
) -> tuple[dict[str, list[str]] | None, bool]:
    split = _check_object(errors, value, "split", required=SPLIT_FIELDS, allowed=SPLIT_FIELDS)
    if split is None:
        return None, False
    structural_ok = True
    ids_by_split: dict[str, list[str]] = {}
    for name in SPLITS:
        raw = split.get(name)
        if not isinstance(raw, list) or not raw:
            _issue(errors, "invalid_type", f"split.{name}", "non-empty list required")
            structural_ok = False
            ids_by_split[name] = []
            continue
        seen: set[str] = set()
        ids: list[str] = []
        for index, cid in enumerate(raw):
            path = f"split.{name}[{index}]"
            if not isinstance(cid, str) or not cid.strip():
                _issue(errors, "invalid_type", path, "non-empty case_id string required")
                structural_ok = False
                continue
            if cid in seen:
                _issue(errors, "duplicate_case_in_split", path, f"duplicate case {cid}")
                structural_ok = False
                continue
            seen.add(cid)
            ids.append(cid)
            if cases_ok and cid not in case_map:
                _issue(errors, "split_unknown_case", path, f"unknown case {cid}")
                structural_ok = False
        ids_by_split[name] = ids
    seen_global: dict[str, str] = {}
    overlap_ok = True
    for name in SPLITS:
        for cid in ids_by_split[name]:
            if cid in seen_global:
                other = seen_global[cid]
                _issue(
                    errors,
                    "split_overlap",
                    f"split.{name}",
                    f"case {cid} also appears in split.{other}",
                )
                if name == SEALED_SPLIT or other == SEALED_SPLIT:
                    _issue(
                        errors,
                        "split_leakage",
                        f"split.{name}",
                        f"sealed case {cid} leaked into split.{other}",
                    )
                overlap_ok = False
            else:
                seen_global[cid] = name
    leakage_ok = True
    if cases_ok:
        family_splits: dict[str, set[str]] = {}
        binary_splits: dict[str, set[str]] = {}
        for name in SPLITS:
            for cid in ids_by_split[name]:
                case = case_map.get(cid)
                if case is None:
                    continue
                family_splits.setdefault(str(case["family"]), set()).add(name)
                binary_splits.setdefault(str(case["binary_sha256"]), set()).add(name)
        for family, owners in sorted(family_splits.items()):
            if len(owners) > 1:
                _issue(
                    errors,
                    "family_split_leakage",
                    "split",
                    f"family {family} crosses splits {sorted(owners)}; "
                    "split by binary/program family",
                )
                leakage_ok = False
        for binary_sha, owners in sorted(binary_splits.items()):
            if len(owners) > 1:
                _issue(
                    errors,
                    "binary_split_leakage",
                    "split",
                    f"binary {binary_sha} crosses splits {sorted(owners)}",
                )
                leakage_ok = False
    assigned_ok = True
    if cases_ok:
        for cid in case_map:
            if cid not in seen_global:
                _issue(errors, "case_unassigned", "split", f"case {cid} is not assigned")
                assigned_ok = False
        all_cases = list(case_map.values())
        sealed_cases = [case_map[cid] for cid in ids_by_split[SEALED_SPLIT] if cid in case_map]
        _check_minimum_coverage(errors, all_cases, "cases")
        _check_minimum_coverage(errors, sealed_cases, "split.sealed_final_test")
        sealed_count = len(ids_by_split[SEALED_SPLIT])
        if sealed_count < MIN_SEALED_CASES:
            _issue(
                errors,
                "sealed_target_too_small",
                "split.sealed_final_test",
                f"need >= {MIN_SEALED_CASES} sealed cases, found {sealed_count}",
            )
    bindings_ok = cases_ok and structural_ok and overlap_ok and assigned_ok and leakage_ok
    return ids_by_split, bindings_ok


def _validate_custody(
    errors: list[dict[str, str]],
    value: Any,
    cases: list[dict[str, Any]],
    split: dict[str, list[str]] | None,
    bindings_ok: bool,
) -> None:
    custody = _check_object(
        errors, value, "custody", required=CUSTODY_FIELDS, allowed=CUSTODY_FIELDS
    )
    if custody is None:
        return
    _check_nonempty_str(errors, custody.get("custodian"), "custody.custodian")
    _check_nonempty_str(errors, custody.get("storage"), "custody.storage")
    _check_hex(
        errors,
        custody.get("sealed_manifest_sha256"),
        "custody.sealed_manifest_sha256",
        64,
    )
    _check_timestamp(errors, custody.get("frozen_at"), "custody.frozen_at")
    _check_hex(
        errors,
        custody.get("freeze_record_sha256"),
        "custody.freeze_record_sha256",
        64,
    )
    if custody.get("unlock_policy") != "once_after_freeze":
        _issue(errors, "unsupported_value", "custody.unlock_policy")
    access_log = custody.get("access_log")
    if not isinstance(access_log, list) or not access_log:
        _issue(
            errors,
            "invalid_type",
            "custody.access_log",
            "non-empty access log list required",
        )
    else:
        for index, entry in enumerate(access_log):
            path = f"custody.access_log[{index}]"
            item = _check_object(
                errors,
                entry,
                path,
                required=ACCESS_LOG_FIELDS,
                allowed=ACCESS_LOG_FIELDS,
            )
            if item is None:
                continue
            _check_nonempty_str(errors, item.get("actor"), f"{path}.actor")
            _check_nonempty_str(errors, item.get("action"), f"{path}.action")
            _check_timestamp(errors, item.get("at"), f"{path}.at")
    if bindings_ok and split is not None:
        expected = sealed_manifest_sha256(cases, split)
        if custody.get("sealed_manifest_sha256") != expected:
            _issue(
                errors,
                "sealed_manifest_sha256_mismatch",
                "custody.sealed_manifest_sha256",
                f"expected {expected}",
            )


def _validate_unlock_events(errors: list[dict[str, str]], prereg: dict[str, Any]) -> None:
    events = prereg.get("sealed_unlock_events")
    if not isinstance(events, list):
        _issue(errors, "invalid_type", "sealed_unlock_events", "list required")
        return
    if events and prereg.get("status") != "FROZEN":
        _issue(
            errors,
            "prereg_not_frozen",
            "sealed_unlock_events",
            "unlock events require a FROZEN preregistration",
        )
    if len(events) > 1:
        _issue(
            errors,
            "sealed_unlock_multiple",
            "sealed_unlock_events",
            "sealed final test may be unlocked at most once",
        )
    try:
        core = prereg_sha256(prereg)
    except (TypeError, ValueError):
        core = None
    custody = prereg.get("custody") if isinstance(prereg.get("custody"), dict) else {}
    frozen_dt = _parse_timestamp(custody.get("frozen_at"))
    seen_ids: set[str] = set()
    for index, event in enumerate(events):
        path = f"sealed_unlock_events[{index}]"
        obj = _check_object(
            errors,
            event,
            path,
            required=UNLOCK_EVENT_FIELDS,
            allowed=UNLOCK_EVENT_FIELDS,
        )
        if obj is None:
            continue
        event_id = obj.get("event_id")
        if _check_nonempty_str(errors, event_id, f"{path}.event_id"):
            assert isinstance(event_id, str)
            if event_id in seen_ids:
                _issue(errors, "duplicate_item", f"{path}.event_id")
            seen_ids.add(event_id)
        _check_nonempty_str(errors, obj.get("actor"), f"{path}.actor")
        _check_nonempty_str(errors, obj.get("authorization_ref"), f"{path}.authorization_ref")
        if obj.get("scope") != SEALED_SPLIT:
            _issue(errors, "unsupported_value", f"{path}.scope")
        unlocked_dt = _check_timestamp(errors, obj.get("unlocked_at"), f"{path}.unlocked_at")
        if unlocked_dt is not None and frozen_dt is not None and unlocked_dt < frozen_dt:
            _issue(
                errors,
                "unlock_before_freeze",
                f"{path}.unlocked_at",
                "sealed unlock must occur at or after custody.frozen_at",
            )
        _check_nonempty_str(errors, obj.get("reason"), f"{path}.reason")
        expires_dt = _check_timestamp(errors, obj.get("expires_at"), f"{path}.expires_at")
        if unlocked_dt is not None and expires_dt is not None and expires_dt <= unlocked_dt:
            _issue(
                errors,
                "unlock_expiry_order",
                f"{path}.expires_at",
                "expires_at must be after unlocked_at",
            )
        if (
            _check_hex(
                errors,
                obj.get("frozen_prereg_sha256"),
                f"{path}.frozen_prereg_sha256",
                64,
            )
            and core is not None
            and obj.get("frozen_prereg_sha256") != core
        ):
            _issue(
                errors,
                "unlocked_prereg_mismatch",
                f"{path}.frozen_prereg_sha256",
                f"expected frozen prereg core sha256 {core}",
            )
        if _check_hex(
            errors,
            obj.get("sealed_manifest_sha256"),
            f"{path}.sealed_manifest_sha256",
            64,
        ):
            expected_manifest = custody.get("sealed_manifest_sha256")
            if (
                isinstance(expected_manifest, str)
                and obj.get("sealed_manifest_sha256") != expected_manifest
            ):
                _issue(
                    errors,
                    "unlocked_sealed_manifest_mismatch",
                    f"{path}.sealed_manifest_sha256",
                )


def _check_case_bindings(
    errors: list[dict[str, str]],
    fixed: dict[str, Any] | None,
    cases: list[dict[str, Any]],
    split: dict[str, list[str]],
) -> None:
    if not isinstance(fixed, dict):
        return
    expected = case_sha256(cases, split)
    if fixed.get("case_sha") != expected:
        _issue(
            errors,
            "case_sha_mismatch",
            "fixed.case_sha",
            f"expected {expected}",
        )


def validate_prereg(prereg: Any) -> list[dict[str, str]]:
    """Validate a V2 four-arm preregistration; return all fail-closed issues."""
    errors: list[dict[str, str]] = []
    if not isinstance(prereg, dict):
        _issue(errors, "invalid_type", "$", "preregistration must be an object")
        return errors
    _check_object(errors, prereg, "$", required=PREREG_FIELDS, allowed=PREREG_FIELDS)
    if prereg.get("schema") != SCHEMA_PREREG:
        _issue(errors, "unsupported_schema", "schema", f"expected {SCHEMA_PREREG}")
    if prereg.get("status") not in ("DRAFT", "FROZEN"):
        _issue(errors, "unsupported_value", "status", "expected DRAFT or FROZEN")
    experiment_id = prereg.get("experiment_id")
    if not isinstance(experiment_id, str) or not experiment_id.strip():
        _issue(errors, "invalid_type", "experiment_id", "non-empty string required")
    protocol = prereg.get("protocol_baseline")
    if not isinstance(protocol, str) or not protocol.strip():
        _issue(errors, "invalid_type", "protocol_baseline", "non-empty string required")
    elif not _is_canonical_protocol_baseline(protocol):
        _issue(
            errors,
            "protocol_baseline_mismatch",
            "protocol_baseline",
            f"must reference the canonical frozen #197 baseline SHA-256 "
            f"{PROTOCOL_BASELINE_SHA256} (standalone #488 validates baseline SHA only; "
            "full SE-00 protocol/corpus hash binding requires the #488+#498 stack)",
        )
    version = prereg.get("prereg_version")
    if not _check_int(errors, version, "prereg_version", minimum=1):
        version = None
    supersedes = prereg.get("supersedes_prereg_sha256")
    if version == 1:
        if supersedes is not None:
            _issue(
                errors,
                "supersedes_invalid",
                "supersedes_prereg_sha256",
                "prereg_version 1 must not supersede a prior prereg",
            )
    elif version is not None:
        if supersedes is None:
            _issue(
                errors,
                "supersedes_required",
                "supersedes_prereg_sha256",
                "prereg_version > 1 requires the prior frozen prereg core sha256",
            )
        else:
            _check_hex(errors, supersedes, "supersedes_prereg_sha256", 64)
    if prereg.get("arms") != list(ARM_ORDER):
        _issue(errors, "arms_invalid", "arms", "must list A0, A1, A2, A3 in order")
    _validate_analysis_plan(errors, prereg.get("analysis_plan"))
    fixed = _validate_fixed(errors, prereg.get("fixed"))
    cases, cases_ok, case_map = _validate_cases(errors, prereg.get("cases"))
    split, bindings_ok = _validate_split(errors, prereg.get("split"), case_map, cases_ok)
    if cases_ok and split is not None and bindings_ok:
        _check_case_bindings(errors, fixed, cases, split)
    _validate_custody(errors, prereg.get("custody"), cases, split, bindings_ok)
    _validate_unlock_events(errors, prereg)
    return errors


def _validate_provider_run(
    errors: list[dict[str, str]],
    provider: Any,
    fixed: dict[str, Any],
    totals: dict[str, Any] | None,
) -> None:
    if not isinstance(provider, dict):
        _issue(errors, "provider_metadata_missing", "provider", "provider metadata required")
        return
    for key in sorted(set(provider) - set(PROVIDER_RUN_FIELDS)):
        _issue(errors, "unknown_field", f"provider.{key}")
    for key in PROVIDER_RUN_FIELDS:
        if key not in provider:
            _issue(errors, "provider_metadata_missing", f"provider.{key}")
    fixed_provider = fixed["provider"]
    if "name" in provider:
        if not _check_nonempty_str(errors, provider.get("name"), "provider.name"):
            _issue(errors, "provider_metadata_missing", "provider.name")
        elif provider.get("name") != fixed_provider["name"]:
            _issue(errors, "provider_mismatch", "provider.name")
    if "api_base" in provider:
        if not _check_nonempty_str(errors, provider.get("api_base"), "provider.api_base"):
            _issue(errors, "provider_metadata_missing", "provider.api_base")
        elif provider.get("api_base") != fixed_provider["api_base"]:
            _issue(errors, "provider_mismatch", "provider.api_base")
    if "request_ids" not in provider:
        return
    request_ids = provider.get("request_ids")
    if not isinstance(request_ids, list):
        _issue(errors, "provider_metadata_missing", "provider.request_ids", "list required")
        return
    seen: set[str] = set()
    for index, request_id in enumerate(request_ids):
        path = f"provider.request_ids[{index}]"
        if not isinstance(request_id, str) or not request_id.strip():
            _issue(errors, "provider_metadata_missing", path, "non-empty string required")
        elif request_id in seen:
            _issue(errors, "duplicate_item", path)
        else:
            seen.add(request_id)
    if totals is not None and isinstance(request_ids, list):
        if len(request_ids) != totals["provider_calls"]:
            _issue(
                errors,
                "provider_request_ids_mismatch",
                "provider.request_ids",
                "request_ids must contain exactly one id per provider call",
            )
        if totals["provider_calls"] > 0 and not request_ids:
            _issue(
                errors,
                "provider_metadata_missing",
                "provider.request_ids",
                "provider calls require request ids",
            )


def _validate_model_run(errors: list[dict[str, str]], model: Any, fixed: dict[str, Any]) -> None:
    if not isinstance(model, dict):
        _issue(errors, "model_metadata_missing", "model", "model metadata required")
        return
    for key in sorted(set(model) - set(MODEL_RUN_FIELDS)):
        _issue(errors, "unknown_field", f"model.{key}")
    for key in MODEL_RUN_FIELDS:
        if key not in model:
            _issue(errors, "model_metadata_missing", f"model.{key}")
    fixed_model = fixed["model"]
    for key in MODEL_RUN_FIELDS:
        if key in model:
            if not _check_nonempty_str(errors, model.get(key), f"model.{key}"):
                _issue(errors, "model_metadata_missing", f"model.{key}")
            elif model.get(key) != fixed_model[key]:
                _issue(errors, "model_mismatch", f"model.{key}")


def _validate_totals(errors: list[dict[str, str]], value: Any) -> dict[str, Any] | None:
    totals = _check_object(errors, value, "totals", required=TOTALS_FIELDS, allowed=TOTALS_FIELDS)
    if totals is None:
        return None
    ok = True
    if not _check_int(errors, totals.get("tokens"), "totals.tokens", minimum=0):
        ok = False
    if not _check_int(errors, totals.get("provider_calls"), "totals.provider_calls", minimum=0):
        ok = False
    if not _check_int(errors, totals.get("retries"), "totals.retries", minimum=0):
        ok = False
    if not _check_int(errors, totals.get("provider_errors"), "totals.provider_errors", minimum=0):
        ok = False
    if not _check_finite_number(errors, totals.get("cost_usd"), "totals.cost_usd", minimum=0.0):
        ok = False
    if not _check_finite_number(
        errors, totals.get("guest_seconds"), "totals.guest_seconds", minimum=0.0
    ):
        ok = False
    if not ok:
        return None
    return {
        "tokens": int(totals["tokens"]),
        "cost_usd": float(totals["cost_usd"]),
        "guest_seconds": float(totals["guest_seconds"]),
        "provider_calls": int(totals["provider_calls"]),
        "retries": int(totals["retries"]),
        "provider_errors": int(totals["provider_errors"]),
    }


def _validate_case_result(
    errors: list[dict[str, str]], value: Any, path: str
) -> dict[str, Any] | None:
    obj = _check_object(
        errors, value, path, required=CASE_RESULT_FIELDS, allowed=CASE_RESULT_FIELDS
    )
    if obj is None:
        return None
    ok = True
    cid = obj.get("case_id")
    if not isinstance(cid, str) or not cid.strip():
        _issue(errors, "invalid_type", f"{path}.case_id", "non-empty string required")
        ok = False
    for key in ("family", "defect_class"):
        if not _check_nonempty_str(errors, obj.get(key), f"{path}.{key}"):
            ok = False
    if not _check_hex(errors, obj.get("binary_sha256"), f"{path}.binary_sha256", 64):
        ok = False
    if obj.get("status") not in STATUSES:
        _issue(
            errors,
            "unsupported_value",
            f"{path}.status",
            f"expected one of {list(STATUSES)}",
        )
        ok = False
    localization = _check_object(
        errors,
        obj.get("localization"),
        f"{path}.localization",
        required=LOCALIZATION_FIELDS,
        allowed=LOCALIZATION_FIELDS,
    )
    if localization is not None and not _check_bool(
        errors, localization.get("correct"), f"{path}.localization.correct"
    ):
        ok = False
    if obj.get("regression_severity") not in REGRESSION_SEVERITIES:
        _issue(
            errors,
            "unsupported_value",
            f"{path}.regression_severity",
            f"expected one of {list(REGRESSION_SEVERITIES)}",
        )
        ok = False
    for key in ("tokens", "provider_calls", "retries"):
        if not _check_int(errors, obj.get(key), f"{path}.{key}", minimum=0):
            ok = False
    for key in ("cost_usd", "guest_seconds"):
        if not _check_finite_number(errors, obj.get(key), f"{path}.{key}", minimum=0.0):
            ok = False
    if not _check_bool(errors, obj.get("provider_error"), f"{path}.provider_error"):
        ok = False
    if not ok or localization is None:
        return None
    return {
        "case_id": cid,
        "family": obj["family"],
        "defect_class": obj["defect_class"],
        "binary_sha256": obj["binary_sha256"],
        "status": obj["status"],
        "localization_correct": bool(localization["correct"]),
        "regression_severity": obj["regression_severity"],
        "tokens": int(obj["tokens"]),
        "cost_usd": float(obj["cost_usd"]),
        "guest_seconds": float(obj["guest_seconds"]),
        "provider_calls": int(obj["provider_calls"]),
        "retries": int(obj["retries"]),
        "provider_error": bool(obj["provider_error"]),
    }


def _validate_case_results(errors: list[dict[str, str]], value: Any) -> list[dict[str, Any]] | None:
    if not isinstance(value, list):
        _issue(errors, "invalid_type", "case_results", "list required")
        return None
    normalized: list[dict[str, Any]] = []
    ok = True
    for index, item in enumerate(value):
        result = _validate_case_result(errors, item, f"case_results[{index}]")
        if result is None:
            ok = False
        else:
            normalized.append(result)
    return normalized if ok else None


def _check_budget_and_stop_rules(
    errors: list[dict[str, str]],
    prereg: dict[str, Any],
    totals: dict[str, Any],
    max_consecutive_failures: int | None,
) -> None:
    fixed = prereg["fixed"]
    budget = fixed["budget"]
    stop = fixed["stop_rules"]
    if totals["tokens"] > budget["max_tokens"]:
        _issue(errors, "budget_overflow", "totals.tokens", "exceeds fixed.budget.max_tokens")
    if totals["cost_usd"] > budget["max_cost_usd"]:
        _issue(errors, "budget_overflow", "totals.cost_usd", "exceeds fixed.budget.max_cost_usd")
    if totals["guest_seconds"] > budget["max_guest_seconds"]:
        _issue(
            errors,
            "budget_overflow",
            "totals.guest_seconds",
            "exceeds fixed.budget.max_guest_seconds",
        )
    if totals["provider_calls"] > stop["max_provider_calls"]:
        _issue(
            errors,
            "provider_call_limit_exceeded",
            "totals.provider_calls",
            "exceeds fixed.stop_rules.max_provider_calls",
        )
    if totals["retries"] > stop["max_retries"]:
        _issue(
            errors,
            "retry_limit_exceeded",
            "totals.retries",
            "exceeds fixed.stop_rules.max_retries",
        )
    if totals["provider_errors"] > 0:
        _issue(
            errors,
            "provider_error_observed",
            "totals.provider_errors",
            "stop_on_provider_error is true; a completed run must stop/not continue "
            "after a provider error",
        )
    if (
        max_consecutive_failures is not None
        and max_consecutive_failures > stop["max_consecutive_failures"]
    ):
        _issue(
            errors,
            "consecutive_failure_limit_exceeded",
            "max_consecutive_failures",
            "exceeds fixed.stop_rules.max_consecutive_failures",
        )


def _validate_run(prereg: dict[str, Any], run: Any) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    if not isinstance(run, dict):
        _issue(errors, "invalid_type", "$", "arm run record must be an object")
        return errors
    _check_object(errors, run, "$", required=RUN_FIELDS, allowed=RUN_FIELDS)
    if prereg.get("status") != "FROZEN":
        _issue(
            errors,
            "prereg_not_frozen",
            "prereg.status",
            "arm runs require a FROZEN preregistration",
        )
    if run.get("schema") != SCHEMA_RUN:
        _issue(errors, "unsupported_schema", "schema", f"expected {SCHEMA_RUN}")
    if run.get("experiment_id") != prereg.get("experiment_id"):
        _issue(errors, "experiment_id_mismatch", "experiment_id")
    if run.get("prereg_sha256") != prereg_sha256(prereg):
        _issue(errors, "prereg_sha_mismatch", "prereg_sha256")
    if not _check_nonempty_str(errors, run.get("run_id"), "run_id"):
        pass
    arm = run.get("arm")
    split = run.get("split")
    if arm not in ARM_ORDER:
        _issue(errors, "unsupported_value", "arm", f"expected one of {list(ARM_ORDER)}")
    if split not in SPLITS:
        _issue(errors, "unsupported_value", "split", f"expected one of {list(SPLITS)}")
    fixed = prereg["fixed"]
    seed = run.get("seed")
    if not _is_int(seed):
        _issue(errors, "invalid_type", "seed", "integer seed required")
    elif seed not in fixed["seeds"]:
        _issue(
            errors,
            "seed_not_preregistered",
            "seed",
            f"seed {seed} is not in fixed.seeds",
        )
    repetition = run.get("repetition")
    if not _is_int(repetition):
        _issue(errors, "invalid_type", "repetition", "integer repetition required")
    elif repetition < 0 or repetition >= int(fixed["repetitions"]):
        _issue(
            errors,
            "repetition_out_of_range",
            "repetition",
            "0 <= repetition < fixed.repetitions",
        )
    if run.get("engine_sha") != fixed["engine_sha"]:
        _issue(errors, "engine_sha_mismatch", "engine_sha")
    if run.get("case_sha") != fixed["case_sha"]:
        _issue(errors, "case_sha_mismatch", "case_sha")
    _validate_model_run(errors, run.get("model"), fixed)
    totals = _validate_totals(errors, run.get("totals"))
    _validate_provider_run(errors, run.get("provider"), fixed, totals)
    max_consecutive = run.get("max_consecutive_failures")
    if not _check_int(errors, max_consecutive, "max_consecutive_failures", minimum=0):
        max_consecutive = None
    started_dt = _check_timestamp(errors, run.get("started_at"), "started_at")
    finished_dt = _check_timestamp(errors, run.get("finished_at"), "finished_at")
    if started_dt is not None and finished_dt is not None and finished_dt < started_dt:
        _issue(errors, "timestamp_order", "finished_at", "finished_at precedes started_at")
    frozen_dt = _parse_timestamp(prereg["custody"].get("frozen_at"))
    if started_dt is not None and frozen_dt is not None and started_dt < frozen_dt:
        _issue(errors, "run_before_freeze", "started_at", "run started before prereg was frozen")
    events = prereg.get("sealed_unlock_events", [])
    event_id = run.get("sealed_unlock_event_id")
    if split == SEALED_SPLIT:
        if not events:
            _issue(
                errors,
                "sealed_unlock_missing",
                "sealed_unlock_event_id",
                "sealed_final_test run requires a sealed unlock event",
            )
        elif event_id is None:
            _issue(errors, "sealed_unlock_missing", "sealed_unlock_event_id")
        else:
            event = next(
                (
                    item
                    for item in events
                    if isinstance(item, dict) and item.get("event_id") == event_id
                ),
                None,
            )
            if event is None:
                _issue(errors, "sealed_unlock_mismatch", "sealed_unlock_event_id")
            else:
                unlocked_dt = _parse_timestamp(event.get("unlocked_at"))
                expires_dt = _parse_timestamp(event.get("expires_at"))
                if started_dt is not None and unlocked_dt is not None and started_dt < unlocked_dt:
                    _issue(
                        errors,
                        "sealed_run_before_unlock",
                        "started_at",
                        "sealed run started before sealed unlock event",
                    )
                if finished_dt is not None and expires_dt is not None and finished_dt > expires_dt:
                    _issue(
                        errors,
                        "sealed_unlock_expired",
                        "finished_at",
                        "sealed run finished after the unlock expiry",
                    )
    elif event_id is not None:
        _issue(
            errors,
            "unexpected_sealed_unlock",
            "sealed_unlock_event_id",
            "only sealed_final_test runs may reference a sealed unlock event",
        )
    case_results = _validate_case_results(errors, run.get("case_results"))
    if isinstance(split, str) and split in SPLITS:
        expected_ids = prereg["split"][split]
        expected_set = set(expected_ids)
        other_ids = set()
        for other in SPLITS:
            if other != split:
                other_ids.update(prereg["split"][other])
        case_map = {item["case_id"]: item for item in prereg["cases"]}
        if case_results is None:
            _issue(errors, "denominator_drift", "case_results", "results invalid or incomplete")
        else:
            seen: set[str] = set()
            for result in case_results:
                cid = result["case_id"]
                if cid in seen:
                    _issue(errors, "duplicate_case_result", "case_results", f"duplicate case {cid}")
                seen.add(cid)
                if cid in other_ids:
                    _issue(
                        errors,
                        "case_leakage",
                        "case_results",
                        f"case {cid} belongs to another split",
                    )
                elif cid not in expected_set:
                    _issue(errors, "denominator_drift", "case_results", f"unknown case {cid}")
                expected_case = case_map.get(cid)
                if expected_case is not None and (
                    result["family"] != expected_case["family"]
                    or result["defect_class"] != expected_case["defect_class"]
                    or result["binary_sha256"] != expected_case["binary_sha256"]
                ):
                    _issue(
                        errors,
                        "case_metadata_mismatch",
                        "case_results",
                        f"case {cid} metadata differs from prereg",
                    )
            missing = sorted(expected_set - seen)
            if missing:
                _issue(
                    errors,
                    "denominator_drift",
                    "case_results",
                    f"missing expected cases: {missing}",
                )
            if totals is not None:
                sum_tokens = sum(item["tokens"] for item in case_results)
                sum_calls = sum(item["provider_calls"] for item in case_results)
                sum_retries = sum(item["retries"] for item in case_results)
                sum_errors = sum(1 for item in case_results if item["provider_error"])
                sum_cost = sum(item["cost_usd"] for item in case_results)
                sum_guest = sum(item["guest_seconds"] for item in case_results)
                if (
                    sum_tokens != totals["tokens"]
                    or sum_calls != totals["provider_calls"]
                    or sum_retries != totals["retries"]
                    or sum_errors != totals["provider_errors"]
                    or not math.isclose(sum_cost, totals["cost_usd"], rel_tol=1e-9, abs_tol=1e-9)
                    or not math.isclose(
                        sum_guest, totals["guest_seconds"], rel_tol=1e-9, abs_tol=1e-9
                    )
                ):
                    _issue(
                        errors,
                        "totals_mismatch",
                        "totals",
                        "totals must equal the sum of case_results",
                    )
    if totals is not None:
        _check_budget_and_stop_rules(errors, prereg, totals, max_consecutive)
    return errors


def validate_run(prereg: Any, run: Any) -> list[dict[str, str]]:
    """Validate one arm run record against a valid V2 preregistration."""
    prereg_errors = validate_prereg(prereg)
    if prereg_errors:
        return prereg_errors
    assert isinstance(prereg, dict)
    return _validate_run(prereg, run)


def _wilson(k: int, n: int, z: float) -> dict[str, float]:
    if n <= 0:
        raise ValueError("Wilson interval requires n > 0")
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n) / denom
    return {"low": max(0.0, center - half), "high": min(1.0, center + half)}


def _compute_metrics(prereg: dict[str, Any], results: list[dict[str, Any]]) -> dict[str, Any]:
    z = NormalDist().inv_cdf(0.5 + float(prereg["analysis_plan"]["confidence_level"]) / 2.0)
    totals = len(results)
    accounting = {status: 0 for status in STATUSES}
    reg_counts = {severity: 0 for severity in REGRESSION_SEVERITIES}
    classes: dict[str, dict[str, Any]] = {}
    binaries: set[str] = set()
    loc_correct = 0
    cost = {
        "tokens": 0,
        "cost_usd": 0.0,
        "guest_seconds": 0.0,
        "provider_calls": 0,
        "retries": 0,
        "provider_errors": 0,
    }
    for result in results:
        status = result["status"]
        accounting[status] += 1
        reg_counts[result["regression_severity"]] += 1
        binaries.add(result["binary_sha256"])
        loc_correct += 1 if result["localization_correct"] else 0
        cost["tokens"] += result["tokens"]
        cost["cost_usd"] += result["cost_usd"]
        cost["guest_seconds"] += result["guest_seconds"]
        cost["provider_calls"] += result["provider_calls"]
        cost["retries"] += result["retries"]
        cost["provider_errors"] += 1 if result["provider_error"] else 0
        cls = classes.setdefault(
            result["defect_class"], {"total": 0, **{status: 0 for status in STATUSES}}
        )
        cls["total"] += 1
        cls[status] += 1
    if totals <= 0:
        raise ExperimentValidationError(
            [_issue_dict("denominator_drift", "case_results", "cannot aggregate zero cases")]
        )
    per_class: dict[str, dict[str, Any]] = {}
    rates: list[float] = []
    per_class_ci: dict[str, dict[str, float]] = {}
    for class_name in sorted(classes):
        row = classes[class_name]
        n = row["total"]
        verified = row["verified"]
        rate = verified / n
        rates.append(rate)
        per_class[class_name] = {
            "total": n,
            "accounting": {status: row[status] for status in STATUSES} | {"total": n},
            "verified_rate": rate,
        }
        per_class_ci[class_name] = _wilson(verified, n, z)
    macro = sum(rates) / len(rates)
    if len(rates) >= 2:
        se = stdev(rates) / math.sqrt(len(rates))
        macro_ci = {"low": max(0.0, macro - z * se), "high": min(1.0, macro + z * se)}
    else:
        macro_ci = {"low": macro, "high": macro}
    max_severity = "none"
    for severity in REGRESSION_SEVERITIES:
        if reg_counts[severity] > 0:
            max_severity = severity
    return {
        "total": totals,
        "accounting": {**{status: accounting[status] for status in STATUSES}, "total": totals},
        "per_class": per_class,
        "micro_verified_rate": accounting["verified"] / totals,
        "macro_verified_rate": macro,
        "distinct_binary_count": len(binaries),
        "regression_severity": {
            "counts": reg_counts,
            "max": max_severity,
            "total_regressions": sum(
                reg_counts[severity] for severity in REGRESSION_SEVERITIES if severity != "none"
            ),
        },
        "localization": {
            "correct": loc_correct,
            "total": totals,
            "rate": loc_correct / totals,
        },
        "cost": {
            **cost,
            "cost_per_verified_repair_usd": (
                cost["cost_usd"] / accounting["verified"] if accounting["verified"] > 0 else None
            ),
        },
        "confidence_intervals": {
            "method": "wilson_for_proportions; normal_approximation_for_macro",
            "confidence_level": float(prereg["analysis_plan"]["confidence_level"]),
            "z": z,
            "micro_verified": _wilson(accounting["verified"], totals, z),
            "macro_verified": macro_ci,
            "localization": _wilson(loc_correct, totals, z),
            "per_class_verified": per_class_ci,
        },
    }


def _issue_dict(code: str, path: str, detail: str = "") -> dict[str, str]:
    entry: dict[str, str] = {"code": code, "path": path}
    if detail:
        entry["detail"] = detail
    return entry


def _validate_metrics(
    errors: list[dict[str, str]],
    metrics: Any,
    path: str,
    *,
    expected_total: int,
    expected_binaries: int,
    confidence_level: float,
) -> None:
    obj = _check_object(errors, metrics, path, required=METRIC_FIELDS, allowed=METRIC_FIELDS)
    if obj is None:
        return
    total = obj.get("total")
    if not _check_int(errors, total, f"{path}.total", minimum=1) or total != expected_total:
        _issue(errors, "denominator_drift", f"{path}.total", f"expected {expected_total}")
        return
    assert isinstance(total, int)
    accounting = _check_object(
        errors,
        obj.get("accounting"),
        f"{path}.accounting",
        required=ACCOUNTING_FIELDS,
        allowed=ACCOUNTING_FIELDS,
    )
    if accounting is not None:
        status_sum = 0
        for status in STATUSES:
            if not _check_int(
                errors, accounting.get(status), f"{path}.accounting.{status}", minimum=0
            ):
                status_sum = -1
            elif status_sum >= 0:
                status_sum += int(accounting[status])
        if accounting.get("total") != total:
            _issue(errors, "report_inconsistent", f"{path}.accounting.total")
        if status_sum >= 0 and status_sum != total:
            _issue(
                errors,
                "report_inconsistent",
                f"{path}.accounting",
                "status counts must sum to total",
            )
    per_class = obj.get("per_class")
    if not isinstance(per_class, dict) or not per_class:
        _issue(errors, "invalid_type", f"{path}.per_class", "non-empty object required")
    else:
        class_total = 0
        class_rates: list[float] = []
        for class_name, row in per_class.items():
            row_path = f"{path}.per_class.{class_name}"
            row_obj = _check_object(
                errors, row, row_path, required=PER_CLASS_FIELDS, allowed=PER_CLASS_FIELDS
            )
            if row_obj is None:
                continue
            row_total = row_obj.get("total")
            if not _check_int(errors, row_total, f"{row_path}.total", minimum=1):
                continue
            class_total += int(row_total)
            row_accounting = _check_object(
                errors,
                row_obj.get("accounting"),
                f"{row_path}.accounting",
                required=ACCOUNTING_FIELDS,
                allowed=ACCOUNTING_FIELDS,
            )
            if row_accounting is not None:
                row_sum = 0
                for status in STATUSES:
                    if _check_int(
                        errors,
                        row_accounting.get(status),
                        f"{row_path}.accounting.{status}",
                        minimum=0,
                    ):
                        row_sum += int(row_accounting[status])
                if row_accounting.get("total") != row_total or row_sum != row_total:
                    _issue(errors, "report_inconsistent", f"{row_path}.accounting")
            rate = row_obj.get("verified_rate")
            if _check_finite_number(
                errors, rate, f"{row_path}.verified_rate", minimum=0.0, maximum=1.0
            ):
                expected_rate = (
                    int(row_accounting["verified"]) / int(row_total) if row_accounting else None
                )
                if expected_rate is not None and not math.isclose(
                    float(rate), expected_rate, rel_tol=1e-12, abs_tol=1e-12
                ):
                    _issue(errors, "report_rate_mismatch", f"{row_path}.verified_rate")
                class_rates.append(float(rate))
        if class_total != total:
            _issue(errors, "denominator_drift", f"{path}.per_class", f"expected total {total}")
        micro = obj.get("micro_verified_rate")
        if _check_finite_number(
            errors, micro, f"{path}.micro_verified_rate", minimum=0.0, maximum=1.0
        ):
            if accounting is not None:
                expected_micro = int(accounting["verified"]) / total
                if not math.isclose(float(micro), expected_micro, rel_tol=1e-12, abs_tol=1e-12):
                    _issue(errors, "report_rate_mismatch", f"{path}.micro_verified_rate")
        macro = obj.get("macro_verified_rate")
        if _check_finite_number(
            errors, macro, f"{path}.macro_verified_rate", minimum=0.0, maximum=1.0
        ):
            if class_rates:
                expected_macro = sum(class_rates) / len(class_rates)
                if not math.isclose(float(macro), expected_macro, rel_tol=1e-12, abs_tol=1e-12):
                    _issue(errors, "report_rate_mismatch", f"{path}.macro_verified_rate")
    binaries = obj.get("distinct_binary_count")
    if (
        not _check_int(errors, binaries, f"{path}.distinct_binary_count", minimum=1)
        or binaries != expected_binaries
    ):
        _issue(
            errors,
            "denominator_drift",
            f"{path}.distinct_binary_count",
            f"expected {expected_binaries}",
        )
    reg = _check_object(
        errors,
        obj.get("regression_severity"),
        f"{path}.regression_severity",
        required=("counts", "max", "total_regressions"),
        allowed=("counts", "max", "total_regressions"),
    )
    if reg is not None:
        counts = _check_object(
            errors,
            reg.get("counts"),
            f"{path}.regression_severity.counts",
            required=REGRESSION_SEVERITIES,
            allowed=REGRESSION_SEVERITIES,
        )
        if counts is not None:
            count_sum = 0
            for severity in REGRESSION_SEVERITIES:
                if _check_int(
                    errors,
                    counts.get(severity),
                    f"{path}.regression_severity.counts.{severity}",
                    minimum=0,
                ):
                    count_sum += int(counts[severity])
            if count_sum != total:
                _issue(errors, "report_inconsistent", f"{path}.regression_severity.counts")
            expected_max = "none"
            for severity in REGRESSION_SEVERITIES:
                if _is_int(counts.get(severity)) and counts[severity] > 0:
                    expected_max = severity
            if reg.get("max") != expected_max:
                _issue(errors, "report_inconsistent", f"{path}.regression_severity.max")
            expected_regs = sum(
                int(counts[s])
                for s in REGRESSION_SEVERITIES
                if s != "none" and _is_int(counts.get(s))
            )
            if reg.get("total_regressions") != expected_regs:
                _issue(
                    errors, "report_inconsistent", f"{path}.regression_severity.total_regressions"
                )
    localization = _check_object(
        errors,
        obj.get("localization"),
        f"{path}.localization",
        required=("correct", "total", "rate"),
        allowed=("correct", "total", "rate"),
    )
    if localization is not None:
        if localization.get("total") != total:
            _issue(errors, "report_inconsistent", f"{path}.localization.total")
        correct = localization.get("correct")
        if _check_int(errors, correct, f"{path}.localization.correct", minimum=0):
            rate = localization.get("rate")
            if _check_finite_number(
                errors, rate, f"{path}.localization.rate", minimum=0.0, maximum=1.0
            ):
                if not math.isclose(
                    float(rate), int(correct) / total, rel_tol=1e-12, abs_tol=1e-12
                ):
                    _issue(errors, "report_rate_mismatch", f"{path}.localization.rate")
    cost = _check_object(
        errors,
        obj.get("cost"),
        f"{path}.cost",
        required=COST_REPORT_FIELDS,
        allowed=COST_REPORT_FIELDS,
    )
    if cost is not None:
        for key in ("tokens", "provider_calls", "retries", "provider_errors"):
            _check_int(errors, cost.get(key), f"{path}.cost.{key}", minimum=0)
        cost_fields_ok = True
        for key in ("cost_usd", "guest_seconds"):
            if not _check_finite_number(errors, cost.get(key), f"{path}.cost.{key}", minimum=0.0):
                cost_fields_ok = False
        verified_count = (
            int(accounting["verified"])
            if isinstance(accounting, dict) and _is_int(accounting.get("verified"))
            else None
        )
        cpv = cost.get("cost_per_verified_repair_usd")
        if cpv is None:
            if verified_count not in (None, 0):
                _issue(
                    errors,
                    "report_inconsistent",
                    f"{path}.cost.cost_per_verified_repair_usd",
                    "must be a number when verified > 0",
                )
        elif _check_finite_number(
            errors,
            cpv,
            f"{path}.cost.cost_per_verified_repair_usd",
            minimum=0.0,
        ):
            if verified_count == 0:
                _issue(
                    errors,
                    "report_inconsistent",
                    f"{path}.cost.cost_per_verified_repair_usd",
                    "must be null when verified == 0",
                )
            elif verified_count is not None and cost_fields_ok:
                expected_cpv = float(cost["cost_usd"]) / verified_count
                if not math.isclose(float(cpv), expected_cpv, rel_tol=1e-9, abs_tol=1e-9):
                    _issue(
                        errors,
                        "report_inconsistent",
                        f"{path}.cost.cost_per_verified_repair_usd",
                    )
    ci = _check_object(
        errors,
        obj.get("confidence_intervals"),
        f"{path}.confidence_intervals",
        required=(
            "method",
            "confidence_level",
            "z",
            "micro_verified",
            "macro_verified",
            "localization",
            "per_class_verified",
        ),
        allowed=(
            "method",
            "confidence_level",
            "z",
            "micro_verified",
            "macro_verified",
            "localization",
            "per_class_verified",
        ),
    )
    if ci is not None:
        if not isinstance(ci.get("method"), str) or not ci.get("method"):
            _issue(errors, "invalid_type", f"{path}.confidence_intervals.method")
        level = ci.get("confidence_level")
        if _check_finite_number(
            errors,
            level,
            f"{path}.confidence_intervals.confidence_level",
            minimum=0.5,
            maximum=0.999999,
        ) and not math.isclose(float(level), confidence_level, rel_tol=1e-12, abs_tol=1e-12):
            _issue(errors, "report_ci_invalid", f"{path}.confidence_intervals.confidence_level")
        _check_finite_number(errors, ci.get("z"), f"{path}.confidence_intervals.z", minimum=0.0)
        micro_value = obj.get("micro_verified_rate")
        macro_value = obj.get("macro_verified_rate")
        loc_rate = localization.get("rate") if isinstance(localization, dict) else None
        for key, point in (
            ("micro_verified", micro_value),
            ("macro_verified", macro_value),
            ("localization", loc_rate),
        ):
            interval = _check_object(
                errors,
                ci.get(key),
                f"{path}.confidence_intervals.{key}",
                required=("low", "high"),
                allowed=("low", "high"),
            )
            if interval is not None:
                low = interval.get("low")
                high = interval.get("high")
                low_ok = _check_finite_number(
                    errors, low, f"{path}.confidence_intervals.{key}.low", minimum=0.0, maximum=1.0
                )
                high_ok = _check_finite_number(
                    errors,
                    high,
                    f"{path}.confidence_intervals.{key}.high",
                    minimum=0.0,
                    maximum=1.0,
                )
                if low_ok and high_ok and float(low) > float(high) + 1e-9:
                    _issue(
                        errors,
                        "report_ci_invalid",
                        f"{path}.confidence_intervals.{key}",
                    )
                if low_ok and high_ok and _is_number(point):
                    if not (float(low) - 1e-9 <= float(point) <= float(high) + 1e-9):
                        _issue(
                            errors,
                            "report_ci_invalid",
                            f"{path}.confidence_intervals.{key}",
                        )
        if isinstance(per_class, dict):
            pci = _check_object(
                errors,
                ci.get("per_class_verified"),
                f"{path}.confidence_intervals.per_class_verified",
                required=tuple(sorted(per_class)),
                allowed=tuple(sorted(per_class)),
            )
            if pci is not None:
                for class_name in sorted(per_class):
                    interval = _check_object(
                        errors,
                        pci.get(class_name),
                        f"{path}.confidence_intervals.per_class_verified.{class_name}",
                        required=("low", "high"),
                        allowed=("low", "high"),
                    )
                    if interval is not None:
                        low_ok = _check_finite_number(
                            errors,
                            interval.get("low"),
                            f"{path}.confidence_intervals.per_class_verified.{class_name}.low",
                            minimum=0.0,
                            maximum=1.0,
                        )
                        high_ok = _check_finite_number(
                            errors,
                            interval.get("high"),
                            f"{path}.confidence_intervals.per_class_verified.{class_name}.high",
                            minimum=0.0,
                            maximum=1.0,
                        )
                        row = per_class.get(class_name)
                        if (
                            low_ok
                            and high_ok
                            and float(interval["low"]) > float(interval["high"]) + 1e-9
                        ):
                            _issue(
                                errors,
                                "report_ci_invalid",
                                f"{path}.confidence_intervals.per_class_verified.{class_name}",
                            )
                        if (
                            low_ok
                            and high_ok
                            and isinstance(row, dict)
                            and _is_number(row.get("verified_rate"))
                        ):
                            if not (
                                float(interval["low"]) - 1e-9
                                <= float(row["verified_rate"])
                                <= float(interval["high"]) + 1e-9
                            ):
                                _issue(
                                    errors,
                                    "report_ci_invalid",
                                    f"{path}.confidence_intervals.per_class_verified.{class_name}",
                                )


def _expected_split_binaries(prereg: dict[str, Any], split: str) -> int:
    cases = {item["case_id"]: item for item in prereg["cases"]}
    return len({cases[cid]["binary_sha256"] for cid in prereg["split"][split]})


def validate_report(
    report: Any,
    prereg: Any,
    runs: Any = None,
    *,
    raw_runs: Any = None,
) -> list[dict[str, str]]:
    """Validate a V2 aggregated report against a valid preregistration and raw runs.

    Raw arm-run documents (runs=... or raw_runs=... / --runs/--run) are
    REQUIRED: every report source_runs entry is verified for arm/split/seed/
    repetition key, run_id and canonical SHA-256 against the actual raw run
    documents, and missing/orphan/duplicate/forged entries are rejected. A
    structural-only validate_report call without raw runs fails closed with
    raw_runs_required; it is not accepted as provenance evidence.
    """
    prereg_errors = validate_prereg(prereg)
    if prereg_errors:
        return prereg_errors
    assert isinstance(prereg, dict)
    errors: list[dict[str, str]] = []
    if not isinstance(report, dict):
        _issue(errors, "invalid_type", "$", "report must be an object")
        return errors
    _check_object(errors, report, "$", required=REPORT_FIELDS, allowed=REPORT_FIELDS)
    if report.get("schema") != SCHEMA_REPORT:
        _issue(errors, "unsupported_schema", "schema", f"expected {SCHEMA_REPORT}")
    if report.get("experiment_id") != prereg["experiment_id"]:
        _issue(errors, "experiment_id_mismatch", "experiment_id")
    if report.get("prereg_sha256") != prereg_sha256(prereg):
        _issue(errors, "prereg_sha_mismatch", "prereg_sha256")
    if report.get("engine_sha") != prereg["fixed"]["engine_sha"]:
        _issue(errors, "engine_sha_mismatch", "engine_sha")
    if report.get("case_sha") != prereg["fixed"]["case_sha"]:
        _issue(errors, "case_sha_mismatch", "case_sha")
    arms = report.get("arms")
    confidence = float(prereg["analysis_plan"]["confidence_level"])
    seed_count = len(prereg["fixed"]["seeds"])
    repetition_count = int(prereg["fixed"]["repetitions"])
    run_count = len(ARM_ORDER) * len(SPLITS) * seed_count * repetition_count
    if not isinstance(arms, dict):
        _issue(errors, "invalid_type", "arms", "object required")
        arms = {}
    else:
        if "A0" not in arms:
            _issue(errors, "baseline_missing", "arms.A0")
        for arm in sorted(set(arms) - set(ARM_ORDER)):
            _issue(errors, "unknown_field", f"arms.{arm}")
        for arm in ARM_ORDER:
            if arm not in arms:
                if arm != "A0":
                    _issue(errors, "report_incomplete", f"arms.{arm}")
                continue
            arm_obj = _check_object(
                errors,
                arms[arm],
                f"arms.{arm}",
                required=ARM_REPORT_FIELDS,
                allowed=ARM_REPORT_FIELDS,
            )
            if arm_obj is None:
                continue
            if arm_obj.get("label") != ARM_DEFINITIONS[arm]["label"]:
                _issue(errors, "unsupported_value", f"arms.{arm}.label")
            if arm_obj.get("description") != ARM_DEFINITIONS[arm]["description"]:
                _issue(errors, "unsupported_value", f"arms.{arm}.description")
            splits = arm_obj.get("splits")
            if not isinstance(splits, dict):
                _issue(errors, "invalid_type", f"arms.{arm}.splits")
                continue
            for split in SPLITS:
                if split not in splits:
                    _issue(errors, "report_incomplete", f"arms.{arm}.splits.{split}")
                    if arm == "A0":
                        _issue(errors, "baseline_missing", f"arms.A0.splits.{split}")
                    continue
                _validate_metrics(
                    errors,
                    splits[split],
                    f"arms.{arm}.splits.{split}",
                    expected_total=len(prereg["split"][split]) * seed_count * repetition_count,
                    expected_binaries=_expected_split_binaries(prereg, split),
                    confidence_level=confidence,
                )
            for split in sorted(set(splits) - set(SPLITS)):
                _issue(errors, "unknown_field", f"arms.{arm}.splits.{split}")
            _validate_metrics(
                errors,
                arm_obj.get("overall"),
                f"arms.{arm}.overall",
                expected_total=len(prereg["cases"]) * seed_count * repetition_count,
                expected_binaries=len({item["binary_sha256"] for item in prereg["cases"]}),
                confidence_level=confidence,
            )
    comparisons = report.get("comparisons")
    if not isinstance(comparisons, dict):
        _issue(errors, "invalid_type", "comparisons", "object required")
    else:
        if set(comparisons) != {"A1", "A2", "A3"}:
            _issue(errors, "report_incomplete", "comparisons", "expected A1, A2, A3 vs A0")
        for arm in ("A1", "A2", "A3"):
            comp = comparisons.get(arm)
            if comp is None:
                continue
            comp_obj = _check_object(
                errors,
                comp,
                f"comparisons.{arm}",
                required=("baseline_arm", "sealed_final_test", "overall"),
                allowed=("baseline_arm", "sealed_final_test", "overall"),
            )
            if comp_obj is None:
                continue
            if comp_obj.get("baseline_arm") != "A0":
                _issue(errors, "unsupported_value", f"comparisons.{arm}.baseline_arm")
            for split_key in ("sealed_final_test", "overall"):
                delta = _check_object(
                    errors,
                    comp_obj.get(split_key),
                    f"comparisons.{arm}.{split_key}",
                    required=("micro_verified_rate_delta", "macro_verified_rate_delta"),
                    allowed=("micro_verified_rate_delta", "macro_verified_rate_delta"),
                )
                if delta is None:
                    continue
                for key in ("micro_verified_rate_delta", "macro_verified_rate_delta"):
                    _check_finite_number(
                        errors,
                        delta.get(key),
                        f"comparisons.{arm}.{split_key}.{key}",
                        minimum=-1.0,
                        maximum=1.0,
                    )
                if isinstance(arms, dict):
                    arm_entry = arms.get(arm)
                    base_entry = arms.get("A0")
                    if isinstance(arm_entry, dict) and isinstance(base_entry, dict):
                        if split_key == "overall":
                            arm_metrics = arm_entry.get("overall")
                            base_metrics = base_entry.get("overall")
                        else:
                            arm_splits = arm_entry.get("splits")
                            base_splits = base_entry.get("splits")
                            arm_metrics = (
                                arm_splits.get(split_key) if isinstance(arm_splits, dict) else None
                            )
                            base_metrics = (
                                base_splits.get(split_key)
                                if isinstance(base_splits, dict)
                                else None
                            )
                        if isinstance(arm_metrics, dict) and isinstance(base_metrics, dict):
                            for metric_key, delta_key in (
                                ("micro_verified_rate", "micro_verified_rate_delta"),
                                ("macro_verified_rate", "macro_verified_rate_delta"),
                            ):
                                if _is_number(arm_metrics.get(metric_key)) and _is_number(
                                    base_metrics.get(metric_key)
                                ):
                                    expected_delta = float(arm_metrics[metric_key]) - float(
                                        base_metrics[metric_key]
                                    )
                                    actual_delta = delta.get(delta_key)
                                    if _is_number(actual_delta) and not math.isclose(
                                        float(actual_delta),
                                        expected_delta,
                                        rel_tol=1e-12,
                                        abs_tol=1e-12,
                                    ):
                                        _issue(
                                            errors,
                                            "report_comparison_mismatch",
                                            f"comparisons.{arm}.{split_key}.{delta_key}",
                                        )
    denominator = _check_object(
        errors,
        report.get("denominator"),
        "denominator",
        required=DENOMINATOR_FIELDS,
        allowed=DENOMINATOR_FIELDS,
    )
    if denominator is not None:
        if denominator.get("total_cases") != len(prereg["cases"]):
            _issue(errors, "denominator_drift", "denominator.total_cases")
        sizes = denominator.get("split_sizes")
        expected_sizes = {name: len(prereg["split"][name]) for name in SPLITS}
        if sizes != expected_sizes:
            _issue(errors, "denominator_drift", "denominator.split_sizes")
        if denominator.get("sealed_target") != len(prereg["split"][SEALED_SPLIT]):
            _issue(errors, "denominator_drift", "denominator.sealed_target")
        if denominator.get("seeds") != prereg["fixed"]["seeds"]:
            _issue(errors, "denominator_drift", "denominator.seeds")
        if denominator.get("repetitions") != prereg["fixed"]["repetitions"]:
            _issue(errors, "denominator_drift", "denominator.repetitions")
        if denominator.get("run_count") != run_count:
            _issue(errors, "denominator_drift", "denominator.run_count")
        if denominator.get("families") != sorted({item["family"] for item in prereg["cases"]}):
            _issue(errors, "denominator_drift", "denominator.families")
        if denominator.get("defect_classes") != sorted(
            {item["defect_class"] for item in prereg["cases"]}
        ):
            _issue(errors, "denominator_drift", "denominator.defect_classes")
        expected_binaries = len({item["binary_sha256"] for item in prereg["cases"]})
        if denominator.get("distinct_binary_count") != expected_binaries:
            _issue(errors, "denominator_drift", "denominator.distinct_binary_count")
    source_runs = report.get("source_runs")
    source_entries: list[tuple[int, tuple[str, str, int, int] | None]] = []
    if not isinstance(source_runs, list) or len(source_runs) != run_count:
        _issue(
            errors,
            "report_incomplete",
            "source_runs",
            f"expected {run_count} arm/split/seed/repetition source runs",
        )
    if isinstance(source_runs, list):
        seen: set[tuple[str, str, int, int]] = set()
        seen_ids: set[str] = set()
        for index, item in enumerate(source_runs):
            path = f"source_runs[{index}]"
            obj = _check_object(
                errors, item, path, required=SOURCE_RUN_FIELDS, allowed=SOURCE_RUN_FIELDS
            )
            if obj is None:
                continue
            arm = obj.get("arm")
            split = obj.get("split")
            seed = obj.get("seed")
            repetition = obj.get("repetition")
            if arm not in ARM_ORDER or split not in SPLITS:
                _issue(errors, "unsupported_value", path)
                continue
            if not _is_int(seed) or seed not in prereg["fixed"]["seeds"]:
                _issue(errors, "seed_not_preregistered", f"{path}.seed")
                continue
            if not _is_int(repetition) or not 0 <= repetition < repetition_count:
                _issue(errors, "repetition_out_of_range", f"{path}.repetition")
                continue
            key = (arm, split, seed, repetition)
            source_entries.append((index, key))
            if key in seen:
                _issue(
                    errors, "report_incomplete", path, "duplicate arm/split/seed/repetition mapping"
                )
            seen.add(key)
            run_id = obj.get("run_id")
            if not _check_nonempty_str(errors, run_id, f"{path}.run_id"):
                pass
            elif run_id in seen_ids:
                _issue(errors, "duplicate_run_id", f"{path}.run_id")
            else:
                seen_ids.add(run_id)
            _check_hex(errors, obj.get("sha256"), f"{path}.sha256", 64)
        expected_keys = {
            (arm, split, seed, repetition)
            for arm in ARM_ORDER
            for split in SPLITS
            for seed in prereg["fixed"]["seeds"]
            for repetition in range(repetition_count)
        }
        if seen != expected_keys:
            _issue(errors, "report_incomplete", "source_runs", "missing arm/split mapping")
    resolved_runs = runs if runs is not None else raw_runs
    if resolved_runs is None:
        _issue(
            errors,
            "raw_runs_required",
            "runs",
            "report validation requires raw arm run documents to verify source_runs "
            "sha256/run_id; structural-only report self-consistency is not accepted",
        )
    elif not isinstance(resolved_runs, list) or not resolved_runs:
        _issue(errors, "invalid_type", "runs", "non-empty list of raw arm run records required")
    else:
        raw_by_key: dict[tuple[str, str, int, int], tuple[int, dict[str, Any]]] = {}
        for raw_index, raw in enumerate(resolved_runs):
            raw_path = f"runs[{raw_index}]"
            if not isinstance(raw, dict):
                _issue(errors, "invalid_type", raw_path, "raw arm run record must be an object")
                continue
            for run_error in _validate_run(prereg, raw):
                item = dict(run_error)
                item["path"] = f"{raw_path}.{run_error.get('path', '$')}"
                errors.append(item)
            arm = raw.get("arm")
            split = raw.get("split")
            seed = raw.get("seed")
            repetition = raw.get("repetition")
            if (
                arm not in ARM_ORDER
                or split not in SPLITS
                or not _is_int(seed)
                or seed not in prereg["fixed"]["seeds"]
                or not _is_int(repetition)
                or not 0 <= repetition < repetition_count
            ):
                continue
            key = (arm, split, seed, repetition)
            if key in raw_by_key:
                _issue(errors, "raw_runs_duplicate", raw_path, f"duplicate raw run for {key}")
                continue
            raw_by_key[key] = (raw_index, raw)
        sources_by_key: dict[tuple[str, str, int, int], int] = {}
        for source_index, source_key in source_entries:
            if source_key is None:
                continue
            sources_by_key[source_key] = source_index
            raw_match = raw_by_key.get(source_key)
            if raw_match is None:
                _issue(
                    errors,
                    "source_run_missing",
                    f"source_runs[{source_index}]",
                    f"no raw run document supplied for {source_key}",
                )
                continue
            raw_index, raw = raw_match
            if not isinstance(source_runs, list) or source_index >= len(source_runs):
                continue
            source_obj = source_runs[source_index]
            if not isinstance(source_obj, dict):
                continue
            if source_obj.get("run_id") != raw.get("run_id"):
                _issue(
                    errors,
                    "source_run_mismatch",
                    f"source_runs[{source_index}].run_id",
                    f"does not match raw runs[{raw_index}].run_id",
                )
            if source_obj.get("sha256") != _sha256_json(raw):
                _issue(
                    errors,
                    "source_run_mismatch",
                    f"source_runs[{source_index}].sha256",
                    f"does not match canonical SHA-256 of raw runs[{raw_index}]",
                )
        for raw_key, (raw_index, _raw) in raw_by_key.items():
            if raw_key not in sources_by_key:
                _issue(
                    errors,
                    "source_run_orphan",
                    f"runs[{raw_index}]",
                    f"raw run {raw_key} is not referenced by report source_runs",
                )
    nonclaims = report.get("nonclaims")
    if nonclaims != list(REPORT_NONCLAIMS):
        _issue(errors, "report_nonclaims_mismatch", "nonclaims")
    aggregate = {"tokens": 0, "cost_usd": 0.0, "guest_seconds": 0.0}
    aggregate_ok = isinstance(arms, dict)
    if aggregate_ok:
        for arm in ARM_ORDER:
            arm_obj = arms.get(arm) if isinstance(arms, dict) else None
            overall = arm_obj.get("overall") if isinstance(arm_obj, dict) else None
            cost = overall.get("cost") if isinstance(overall, dict) else None
            if not (
                isinstance(cost, dict)
                and _is_int(cost.get("tokens"))
                and _is_number(cost.get("cost_usd"))
                and _is_number(cost.get("guest_seconds"))
            ):
                aggregate_ok = False
                break
            aggregate["tokens"] += int(cost["tokens"])
            aggregate["cost_usd"] += float(cost["cost_usd"])
            aggregate["guest_seconds"] += float(cost["guest_seconds"])
    if aggregate_ok:
        budget = prereg["fixed"]["budget"]
        if aggregate["tokens"] > budget["max_tokens"]:
            _issue(
                errors,
                "budget_overflow",
                "arms",
                "aggregate tokens exceed fixed.budget.max_tokens",
            )
        if aggregate["cost_usd"] > float(budget["max_cost_usd"]) + 1e-9:
            _issue(
                errors,
                "budget_overflow",
                "arms",
                "aggregate cost_usd exceeds fixed.budget.max_cost_usd",
            )
        if aggregate["guest_seconds"] > float(budget["max_guest_seconds"]) + 1e-9:
            _issue(
                errors,
                "budget_overflow",
                "arms",
                "aggregate guest_seconds exceeds fixed.budget.max_guest_seconds",
            )
    return errors


def _report_result(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "case_id": item["case_id"],
        "family": item["family"],
        "defect_class": item["defect_class"],
        "binary_sha256": item["binary_sha256"],
        "status": item["status"],
        "localization_correct": bool(item["localization"]["correct"]),
        "regression_severity": item["regression_severity"],
        "tokens": item["tokens"],
        "cost_usd": item["cost_usd"],
        "guest_seconds": item["guest_seconds"],
        "provider_calls": item["provider_calls"],
        "retries": item["retries"],
        "provider_error": item["provider_error"],
    }


def _delta(arm_metrics: dict[str, Any], baseline_metrics: dict[str, Any], key: str) -> float:
    return float(arm_metrics[key]) - float(baseline_metrics[key])


def build_report(prereg: Any, runs: Any) -> dict[str, Any]:
    """Validate all 12 arm/split runs and build the deterministic V2 report."""
    issues = validate_prereg(prereg)
    if not issues and isinstance(prereg, dict) and prereg.get("status") != "FROZEN":
        issues = [_issue_dict("prereg_not_frozen", "status", "report requires FROZEN prereg")]
    if issues:
        raise ExperimentValidationError(issues)
    assert isinstance(prereg, dict)
    if not isinstance(runs, list) or not runs:
        raise ExperimentValidationError(
            [_issue_dict("invalid_type", "runs", "non-empty list of run records required")]
        )
    run_errors: list[dict[str, str]] = []
    validated: list[dict[str, Any]] = []
    for index, run in enumerate(runs):
        errors = _validate_run(prereg, run)
        if errors:
            for item in errors:
                entry = dict(item)
                entry["path"] = f"runs[{index}].{item.get('path', '$')}"
                run_errors.append(entry)
        else:
            validated.append(run)
    if run_errors:
        raise ExperimentValidationError(run_errors)
    seeds = list(prereg["fixed"]["seeds"])
    repetitions = int(prereg["fixed"]["repetitions"])
    by_key: dict[tuple[str, str, int, int], dict[str, Any]] = {}
    seen_ids: set[str] = set()
    grouping_errors: list[dict[str, str]] = []
    for run in validated:
        arm = run["arm"]
        split = run["split"]
        run_id = run["run_id"]
        if run_id in seen_ids:
            _issue(grouping_errors, "duplicate_run_id", "runs", f"duplicate run_id {run_id}")
        seen_ids.add(run_id)
        key = (arm, split, run["seed"], run["repetition"])
        if key in by_key:
            code = "sealed_rerun_after_final" if split == SEALED_SPLIT else "duplicate_run"
            _issue(
                grouping_errors, code, "runs", f"duplicate run for {arm}/{split}/{key[2]}/{key[3]}"
            )
        else:
            by_key[key] = run
    for arm in ARM_ORDER:
        for split in SPLITS:
            for seed in seeds:
                for repetition in range(repetitions):
                    if (arm, split, seed, repetition) not in by_key:
                        _issue(
                            grouping_errors,
                            "arm_run_missing",
                            "runs",
                            f"missing run for {arm}/{split}/seed={seed}/rep={repetition}",
                        )
                        if arm == "A0":
                            _issue(
                                grouping_errors,
                                "baseline_missing",
                                "runs",
                                f"missing baseline run for A0/{split}/seed={seed}/rep={repetition}",
                            )
                        if split == SEALED_SPLIT:
                            _issue(
                                grouping_errors,
                                "sealed_run_missing",
                                "runs",
                                f"missing sealed run for {arm}/seed={seed}/rep={repetition}",
                            )
    if grouping_errors:
        raise ExperimentValidationError(grouping_errors)
    arms_report: dict[str, Any] = {}
    for arm in ARM_ORDER:
        splits_report: dict[str, Any] = {}
        overall_results: list[dict[str, Any]] = []
        for split in SPLITS:
            results: list[dict[str, Any]] = []
            for seed in seeds:
                for repetition in range(repetitions):
                    run = by_key[(arm, split, seed, repetition)]
                    results.extend(_report_result(item) for item in run["case_results"])
            splits_report[split] = _compute_metrics(prereg, results)
            overall_results.extend(results)
        arms_report[arm] = {
            "label": ARM_DEFINITIONS[arm]["label"],
            "description": ARM_DEFINITIONS[arm]["description"],
            "splits": splits_report,
            "overall": _compute_metrics(prereg, overall_results),
        }
    comparisons: dict[str, Any] = {}
    for arm in ("A1", "A2", "A3"):
        comparisons[arm] = {
            "baseline_arm": "A0",
            "sealed_final_test": {
                "micro_verified_rate_delta": _delta(
                    arms_report[arm]["splits"][SEALED_SPLIT],
                    arms_report["A0"]["splits"][SEALED_SPLIT],
                    "micro_verified_rate",
                ),
                "macro_verified_rate_delta": _delta(
                    arms_report[arm]["splits"][SEALED_SPLIT],
                    arms_report["A0"]["splits"][SEALED_SPLIT],
                    "macro_verified_rate",
                ),
            },
            "overall": {
                "micro_verified_rate_delta": _delta(
                    arms_report[arm]["overall"], arms_report["A0"]["overall"], "micro_verified_rate"
                ),
                "macro_verified_rate_delta": _delta(
                    arms_report[arm]["overall"], arms_report["A0"]["overall"], "macro_verified_rate"
                ),
            },
        }
    report = {
        "schema": SCHEMA_REPORT,
        "experiment_id": prereg["experiment_id"],
        "prereg_sha256": prereg_sha256(prereg),
        "engine_sha": prereg["fixed"]["engine_sha"],
        "case_sha": prereg["fixed"]["case_sha"],
        "arms": arms_report,
        "comparisons": comparisons,
        "denominator": {
            "total_cases": len(prereg["cases"]),
            "split_sizes": {name: len(prereg["split"][name]) for name in SPLITS},
            "sealed_target": len(prereg["split"][SEALED_SPLIT]),
            "seeds": seeds,
            "repetitions": repetitions,
            "run_count": len(ARM_ORDER) * len(SPLITS) * len(seeds) * repetitions,
            "families": sorted({item["family"] for item in prereg["cases"]}),
            "defect_classes": sorted({item["defect_class"] for item in prereg["cases"]}),
            "distinct_binary_count": len({item["binary_sha256"] for item in prereg["cases"]}),
        },
        "source_runs": [
            {
                "arm": arm,
                "split": split,
                "seed": seed,
                "repetition": repetition,
                "run_id": by_key[(arm, split, seed, repetition)]["run_id"],
                "sha256": _sha256_json(by_key[(arm, split, seed, repetition)]),
            }
            for arm in ARM_ORDER
            for split in SPLITS
            for seed in seeds
            for repetition in range(repetitions)
        ],
        "nonclaims": list(REPORT_NONCLAIMS),
    }
    report_errors = validate_report(report, prereg, runs=validated)
    if report_errors:
        raise ExperimentValidationError(report_errors)
    return report


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _print_json(payload: Any) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n")


def _emit_errors(errors: list[dict[str, str]]) -> int:
    _print_json({"ok": False, "errors": errors})
    return 1


def _run_paths(args: argparse.Namespace) -> list[Path]:
    paths: list[Path] = []
    if getattr(args, "run", None):
        paths.extend(Path(item) for item in args.run)
    if getattr(args, "runs", None):
        runs_dir = Path(args.runs)
        if not runs_dir.is_dir():
            raise IsADirectoryError(f"--runs directory not found: {runs_dir}")
        paths.extend(sorted(runs_dir.glob("*.json")))
    return paths


def _cmd_validate_prereg(args: argparse.Namespace) -> int:
    prereg = _load_json(Path(args.prereg))
    errors = validate_prereg(prereg)
    if errors:
        return _emit_errors(errors)
    assert isinstance(prereg, dict)
    _print_json(
        {
            "ok": True,
            "schema": SCHEMA_PREREG,
            "status": prereg["status"],
            "experiment_id": prereg["experiment_id"],
            "prereg_sha256": prereg_sha256(prereg),
            "case_sha": prereg["fixed"]["case_sha"],
            "sealed_cases": len(prereg["split"][SEALED_SPLIT]),
            "sealed_unlock_events": len(prereg["sealed_unlock_events"]),
            "families": sorted({item["family"] for item in prereg["cases"]}),
            "defect_classes": sorted({item["defect_class"] for item in prereg["cases"]}),
        }
    )
    return 0


def _cmd_validate_run(args: argparse.Namespace) -> int:
    prereg = _load_json(Path(args.prereg))
    prereg_errors = validate_prereg(prereg)
    if prereg_errors:
        return _emit_errors(prereg_errors)
    run = _load_json(Path(args.run))
    errors = validate_run(prereg, run)
    if errors:
        return _emit_errors(errors)
    assert isinstance(run, dict)
    _print_json(
        {
            "ok": True,
            "schema": SCHEMA_RUN,
            "experiment_id": run["experiment_id"],
            "arm": run["arm"],
            "split": run["split"],
            "run_id": run["run_id"],
            "sealed_unlock_event_id": run["sealed_unlock_event_id"],
            "cases": len(run["case_results"]),
        }
    )
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    prereg = _load_json(Path(args.prereg))
    paths = _run_paths(args)
    if not paths:
        sys.stderr.write("no run records supplied; use --runs DIR or --run FILE\n")
        return 2
    runs = [_load_json(path) for path in paths]
    try:
        report = build_report(prereg, runs)
    except ExperimentValidationError as exc:
        return _emit_errors(exc.errors)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8"
    )
    _print_json(
        {
            "ok": True,
            "schema": SCHEMA_REPORT,
            "out": str(out),
            "report_sha256": _sha256_json(report),
            "source_runs": len(report["source_runs"]),
            "sealed_target": report["denominator"]["sealed_target"],
        }
    )
    return 0


def _cmd_validate_report(args: argparse.Namespace) -> int:
    prereg = _load_json(Path(args.prereg))
    prereg_errors = validate_prereg(prereg)
    if prereg_errors:
        return _emit_errors(prereg_errors)
    report = _load_json(Path(args.report))
    paths = _run_paths(args)
    if not paths:
        sys.stderr.write("no raw run records supplied; use --runs DIR or --run FILE\n")
        return 2
    runs = [_load_json(path) for path in paths]
    errors = validate_report(report, prereg, runs=runs)
    if errors:
        return _emit_errors(errors)
    assert isinstance(report, dict)
    _print_json(
        {
            "ok": True,
            "schema": SCHEMA_REPORT,
            "experiment_id": report["experiment_id"],
            "arms": sorted(report["arms"]),
            "source_runs": len(report["source_runs"]),
        }
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SE-06 V2 four-arm experiment preregistration/run/report validator (offline)."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    prereg_cmd = sub.add_parser("validate-prereg", help="validate a V2 preregistration")
    prereg_cmd.add_argument("--prereg", required=True)
    prereg_cmd.set_defaults(func=_cmd_validate_prereg)
    run_cmd = sub.add_parser("validate-run", help="validate one arm run record")
    run_cmd.add_argument("--prereg", required=True)
    run_cmd.add_argument("--run", required=True)
    run_cmd.set_defaults(func=_cmd_validate_run)
    report_cmd = sub.add_parser(
        "report",
        help="build a deterministic report from all arm/split/seed/repetition runs",
    )
    report_cmd.add_argument("--prereg", required=True)
    report_cmd.add_argument("--runs", help="directory of *.json run records")
    report_cmd.add_argument("--run", action="append", help="explicit run record (repeatable)")
    report_cmd.add_argument("--out", required=True)
    report_cmd.set_defaults(func=_cmd_report)
    validate_cmd = sub.add_parser(
        "validate-report",
        help="validate an aggregated report against raw run documents",
    )
    validate_cmd.add_argument("--prereg", required=True)
    validate_cmd.add_argument("--report", required=True)
    validate_cmd.add_argument("--runs", help="directory of raw *.json run records (required)")
    validate_cmd.add_argument(
        "--run", action="append", help="explicit raw run record (repeatable; required)"
    )
    validate_cmd.set_defaults(func=_cmd_validate_report)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"input error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
