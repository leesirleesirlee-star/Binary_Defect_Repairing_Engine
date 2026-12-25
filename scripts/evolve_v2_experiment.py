#!/usr/bin/env python3
"""SE-06 V2 four-arm evolution experiment preregistration and validator.

Offline/deterministic harness only. It validates a V2 preregistration, arm run
records and an aggregated report against fixed JSON schemas. It never calls a
model, provider, guest, network or subprocess, never reads provider keys, and
writes no repository file unless an explicit CLI output path is supplied.

The SE-00 protocol/corpus library (in flight) may feed canonical case records,
split, custody and canonical protocol/corpus documents through these pure JSON
functions; this module does not import or modify that library's files. V2
preregistrations bind the SE-00 EvolutionExperimentProtocolV2 canonical SHA-256
(evolve_protocol_sha256) and EvolutionCorpusManifestV2 canonical manifest
SHA-256 (corpus_manifest_sha256) as required top-level fields; arm runs and
reports must repeat the exact same values. Optional canonical SE-00 protocol
and/or corpus manifest JSON can be supplied for full #485-equivalent canonical
validation (exact keys/fields/arms/fixed controls/metrics/minimum data/budgets/
stop rules/evidence/claims/version-supersedes-changes/baseline hash and cases/
provenance/support status/splits/leakage/split_sha256/custody/access logs/
timestamps/manifest hash; sealed custody access_log must be non-empty)
followed by canonical-hash and case/split projection cross-checks, without
importing #485. Error codes mirror #485 where feasible
(e.g. invalid_protocol, invalid_manifest, invalid_arms, invalid_metrics,
invalid_split_hash, split_overlap, binary_split_leakage, family_split_leakage,
manifest_hash_mismatch, protocol_hash_mismatch, invalid_custody, invalid_unlock_event,
legacy_unlock_event_missing_binding, manifest_binding_mismatch,
protocol_binding_mismatch, explicit_now_required, unlock_state_required,
invalid_unlock_state, unlock_event_replayed, unlock_nonce_replayed,
sealed_already_unlocked, custody_expired, custody_not_yet_valid).
Optional append-only protocol chain and canonical sealed unlock event list are
validated with the same rules. Canonical SE-00 unlock events are
EvolutionCorpusUnlockEventV2 (schema_version, event_id, split, split_sha256,
manifest_sha256, protocol_sha256, custody_person, access_log, reason,
timestamp, expiry, nonce): manifest/protocol/split/custody bound, non-empty
access_log, explicit timezone-aware now, and a caller-owned one-time
consumption state (Se00UnlockConsumptionState / UnlockConsumptionState or a
compatible state mapping) are required for non-empty event lists; legacy
8-key unbound events are rejected with legacy_unlock_event_missing_binding.
Legacy evolve-v2-*-v1 unbound
artifacts are rejected unless explicitly opted in via allow_legacy=True /
--allow-legacy-unbound. The V2 prereg validates, it does not fabricate data:
every case, family, class, license, SHA, run result and sealed target must be
supplied and pass the fail-closed checks below before a report can be built.
The frozen core binds an append-only prereg_version /
supersedes_prereg_sha256 chain based on #197 PREREGISTRATION_V2.

**Stacked binding scope (this PR, #498 on #488):** this PR adds the required
evolve_protocol_sha256 / corpus_manifest_sha256 binding fields plus full local
canonical SE-00 protocol/corpus and V2 unlock-event validation; standalone
#488 validates only the canonical frozen #197 baseline SHA-256
9fb456e1ae4e7b271c8048152f9019552fbc2c34609809a4f66c8cb45670451f and must not
be treated as canonical V2/SE-00 evidence alone. protocol_baseline must
reference that frozen #197 baseline SHA-256 (bare SHA or canonical #197
label+SHA); arbitrary self-declared values fail closed as
protocol_baseline_mismatch. validate_report requires the actual raw arm-run
documents (runs=... / raw_runs=... / --runs/--run) and verifies every report
source_runs key/run_id/canonical SHA-256 against them; missing raw runs fail
closed as raw_runs_required and forged/orphan/missing/duplicate raw runs are
rejected. Custody access_log ordering/actor authority and
freeze_record_sha256 content remain schema-validated only here; raw custody
evidence or canonical SE-00 custody binding is required for provenance.

Four arms:
    A0  baseline (no memory, no skill; reference arm)
    A1  binary-only memory
    A2  candidate skill
    A3  human-approved control

Schemas (current):
    evolve-v2-prereg-v2  fixed model/prompt/provider/budget/guest/oracle,
                         engine_sha, case_sha, seeds, repetitions and stop
                         rules; four arms A0-A3; case records with license;
                         disjoint fit/validation/sealed_final_test split with
                         no family/binary leakage and >=2 families x >=2
                         classes plus >=40 sealed cases; custody record with
                         access log, freeze/expiry fields and at most one
                         sealed unlock event (once, after frozen_at; events are
                         excluded from the frozen core hash). Requires
                         protocol_baseline, evolve_protocol_sha256 and
                         corpus_manifest_sha256 (both lowercase 64-hex), plus
                         prereg_version and append-only supersedes_prereg_sha256.
    evolve-v2-arm-run-v2 one arm x split x seed x repetition record:
                         provider/model metadata, timestamps, sealed unlock
                         binding/expiry (sealed split only), complete per-case
                         results (no denominator drift, cherry-pick or leakage),
                         exact evolve_protocol_sha256 / corpus_manifest_sha256
                         bindings to the prereg, and bounded totals (per-run
                         budget and stop rules; aggregate experiment budget is
                         checked in the report).
    evolve-v2-report-v2  complete four-arm x three-split x seeds x repetitions
                         aggregate: per-class, macro and micro verified rates,
                         distinct binary count, unsupported/rejected/unmeasured/
                         no_verdict accounting, regression severity, localization,
                         cost/token/guest seconds, retries, confidence intervals,
                         cost per verified repair and deltas vs A0; repeats the
                         exact evolve_protocol_sha256 / corpus_manifest_sha256
                         bindings. A complete report requires baseline A0 and
                         exactly one run per (arm, split, seed, repetition);
                         duplicate sealed runs after the single unlock are
                         rejected.
    legacy v1            evolve-v2-prereg-v1 / evolve-v2-arm-run-v1 /
                         evolve-v2-report-v1 remain valid only with explicit
                         allow_legacy=True or --allow-legacy-unbound; they are
                         rejected with legacy_schema_unbound otherwise. v2 is
                         required for newly generated preregistrations/runs/
                         reports and for all SE-00 binding checks.

CLI (exit 0 valid, 1 validation failure, 2 input/usage error):
    python scripts/evolve_v2_experiment.py validate-prereg --prereg PREREG.json
    python scripts/evolve_v2_experiment.py validate-run --prereg PREREG.json --run RUN.json
    python scripts/evolve_v2_experiment.py report --prereg PREREG.json --runs DIR --out REPORT.json
    python scripts/evolve_v2_experiment.py validate-report --prereg PREREG.json \
        --report REPORT.json --runs DIR
    (validate-report must be given the raw run documents via --runs DIR or --run FILE;
     it recomputes/verifies source_runs hashes, run_ids and arm/split/seed/repetition keys)

Optional flags on each command:
    --se00-protocol FILE           canonical EvolutionExperimentProtocolV2 JSON;
                                   full #485-equivalent validation first, then
                                   computed canonical SHA-256 must match the
                                   prereg evolve_protocol_sha256
    --se00-corpus-manifest FILE    canonical EvolutionCorpusManifestV2 JSON;
                                   full #485-equivalent validation first, then
                                   canonical manifest SHA-256 must match the
                                   prereg corpus_manifest_sha256, its
                                   protocol_sha256 must match, and its SE-00
                                   cases/splits projection must equal the
                                   prereg cases/split
    --se00-protocol-chain FILE     JSON list of sealed protocol artifacts;
                                   append-only chain rules (V2 start,
                                   increment/supersedes/stability/no duplicates)
                                   plus last-hash binding to the prereg
    --se00-unlock-event FILE       canonical SE-00 EvolutionCorpusUnlockEventV2
                                   sealed_final_test unlock event JSON
                                   (repeatable; at most one; requires
                                   --se00-corpus-manifest, --se00-unlock-now and
                                   --se00-unlock-state); manifest/protocol/nonce
                                   binding, access log, custody/event window,
                                   explicit now and one-time consumption state
                                   validated; legacy 8-key events rejected
    --se00-unlock-now TIME         explicit timezone-aware ISO-8601 now required
                                   with --se00-unlock-event (V2 unlock validation)
    --se00-unlock-state FILE       caller-owned SE-00 unlock consumption state
                                   JSON (EvolutionCorpusUnlockConsumptionV1 or
                                   used-markers mapping); loaded if present (fresh
                                   empty state if absent) and written on a
                                   successful command when --se00-unlock-event is
                                   supplied; replay/changed-manifest second
                                   unlock fails closed across invocations
    --allow-legacy-unbound         explicitly allow legacy v1 unbound
                                   artifacts (no SHA binding); v2 remains the
                                   default and is required for SE-00 binding

No provider/guest run and no formal acceptance is performed by this harness.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from statistics import NormalDist, stdev
from typing import Any

SCHEMA_PREREG = "evolve-v2-prereg-v2"
SCHEMA_RUN = "evolve-v2-arm-run-v2"
SCHEMA_REPORT = "evolve-v2-report-v2"
LEGACY_SCHEMA_PREREG = "evolve-v2-prereg-v1"
LEGACY_SCHEMA_RUN = "evolve-v2-arm-run-v1"
LEGACY_SCHEMA_REPORT = "evolve-v2-report-v1"
BINDING_FIELDS = ("evolve_protocol_sha256", "corpus_manifest_sha256")
SE00_PROTOCOL_SCHEMA = "EvolutionExperimentProtocolV2"
SE00_CORPUS_MANIFEST_SCHEMA = "EvolutionCorpusManifestV2"
SE00_PROTOCOL_HASH_DOMAIN = "EvolutionExperimentProtocolV2\n"
SE00_CORPUS_MANIFEST_HASH_DOMAIN = "EvolutionCorpusManifestV2\n"
SE00_SPLIT_HASH_DOMAIN = "EvolutionCorpusSplitV1\n"
SE00_BASELINE_DOCUMENT_SHA256 = "9fb456e1ae4e7b271c8048152f9019552fbc2c34609809a4f66c8cb45670451f"
SE00_PROTOCOL_STATUS = "FROZEN_PENDING_M1_M4_OWNER_APPROVAL_AND_SEALED_HOLDOUT"
SE00_APPROVAL_ROLES = ("M1", "M4", "Owner")
SE00_MIN_BINARY_FAMILIES = 2
SE00_MIN_DEFECT_CLASSES = 2
SE00_MIN_SEALED_CASES = 40
SE00_PRIMARY_METRIC = "case_level_end_to_end_verified_rate"
SE00_REQUIRED_SAFETY_METRICS = (
    "regression_count",
    "regression_severity",
    "unsupported_count",
    "unmeasured_count",
    "verifier_failures",
    "oracle_failures",
)
SE00_REQUIRED_SECONDARY_METRICS = (
    "localization_success",
    "cross_binary_transfer",
    "rounds",
    "tokens",
    "guest_seconds",
    "wall_seconds",
    "candidate_generation_failures",
)
SE00_REQUIRED_EVIDENCE_KINDS = (
    "historical_old_summary",
    "live_summary",
    "in_place_replay",
    "corpus_run_10_case",
    "negative_run",
    "v2_formal_experiment",
)
SE00_ARM_ORDER = ("A0", "A1", "A2", "A3")
SE00_ARM_SPECS = {
    "A0": ("baseline", "none"),
    "A1": ("binary_only_memory", "binary_only_memory"),
    "A2": ("candidate_skill", "gate_approved_candidate_skill"),
    "A3": ("human_approved_control", "m1_approved_stable_skill_library"),
}
SE00_FIXED_CONTROL_KEYS = (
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
SE00_BUDGET_KEYS = (
    "attempts_per_case",
    "tokens_per_case",
    "guest_seconds_per_case",
    "wall_seconds_per_case",
    "human_review_minutes_per_case",
    "provider_calls_per_case",
)
SE00_STOP_RULES = {
    "stop_on_false_accept": True,
    "stop_on_verifier_failure": True,
    "stop_on_oracle_failure": True,
    "stop_on_infrastructure_corruption": True,
    "stop_on_budget_exhaustion": True,
    "allow_interim_efficacy_stop": False,
}
SE00_CLAIMS = {
    "experiment_run": False,
    "provider_calls_made": False,
    "formal_approval_claimed": False,
    "v2_complete": False,
    "general_capability_claimed": False,
}
SE00_PROTOCOL_BODY_KEYS = (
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
)
SE00_PROTOCOL_KEYS = (*SE00_PROTOCOL_BODY_KEYS, "protocol_sha256")
SE00_MANIFEST_BODY_KEYS = {
    "schema_version",
    "corpus_id",
    "protocol_sha256",
    "cases",
    "splits",
    "custody",
}
SE00_MANIFEST_KEYS = SE00_MANIFEST_BODY_KEYS | {"split_sha256", "manifest_sha256"}
SE00_CASE_KEYS = (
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
)
SE00_PROJECTION_CASE_KEYS = (
    "case_id",
    "binary_family_id",
    "defect_class",
    "binary_sha256",
    "license",
)
SE00_PROVENANCE_KEYS = ("source_kind", "source_ref", "source_sha256")
SE00_ACCESS_LOG_KEYS = ("actor", "action", "reason", "timestamp")
SE00_CUSTODY_KEYS = (
    "split",
    "split_sha256",
    "custody_person",
    "access_log",
    "reason",
    "timestamp",
    "expiry",
)
SE00_UNLOCK_EVENT_SCHEMA_VERSION = "EvolutionCorpusUnlockEventV2"
SE00_UNLOCK_CONSUMPTION_SCHEMA_VERSION = "EvolutionCorpusUnlockConsumptionV1"
SE00_UNLOCK_EVENT_KEYS = (
    "schema_version",
    "event_id",
    "split",
    "split_sha256",
    "manifest_sha256",
    "protocol_sha256",
    "custody_person",
    "access_log",
    "reason",
    "timestamp",
    "expiry",
    "nonce",
)
SE00_LEGACY_UNLOCK_EVENT_KEYS = (
    "event_id",
    "split",
    "split_sha256",
    "custody_person",
    "access_log",
    "reason",
    "timestamp",
    "expiry",
)
_SE00_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
PROTOCOL_BASELINE_SHA256 = SE00_BASELINE_DOCUMENT_SHA256
PROTOCOL_BASELINE = "#197 PREREGISTRATION_V2_FROZEN.md SHA-256 " + PROTOCOL_BASELINE_SHA256
STANDALONE_BINDING_NOTE = (
    "stacked #488+#498; full SE-00 protocol/corpus binding requires this PR; "
    "standalone #488 validates only the #197 baseline SHA"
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
    "evolve_protocol_sha256",
    "corpus_manifest_sha256",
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
PREREG_FIELDS_LEGACY = tuple(item for item in PREREG_FIELDS if item not in BINDING_FIELDS)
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
    "evolve_protocol_sha256",
    "corpus_manifest_sha256",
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
RUN_FIELDS_LEGACY = tuple(item for item in RUN_FIELDS if item not in BINDING_FIELDS)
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
    "evolve_protocol_sha256",
    "corpus_manifest_sha256",
    "engine_sha",
    "case_sha",
    "arms",
    "comparisons",
    "denominator",
    "source_runs",
    "nonclaims",
)
REPORT_FIELDS_LEGACY = tuple(item for item in REPORT_FIELDS if item not in BINDING_FIELDS)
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


def se00_protocol_sha256(protocol: dict[str, Any]) -> str:
    """SE-00 #485 canonical SHA-256 of an EvolutionExperimentProtocolV2 body.

    Domain-separated SHA-256 over canonical JSON of the protocol object without
    its protocol_sha256 field. Plain dict/JSON only; no #485 module import.
    """
    if not isinstance(protocol, dict):
        raise ValueError("SE-00 protocol artifact must be a JSON object")
    body = {key: value for key, value in protocol.items() if key != "protocol_sha256"}
    return hashlib.sha256(
        (SE00_PROTOCOL_HASH_DOMAIN + _canonical_json(body)).encode("utf-8")
    ).hexdigest()


def se00_corpus_manifest_sha256(manifest: dict[str, Any]) -> str:
    """SE-00 #485 canonical SHA-256 of an EvolutionCorpusManifestV2 body.

    Domain-separated SHA-256 over canonical JSON of the manifest object without
    its manifest_sha256 field. Plain dict/JSON only; no #485 module import.
    """
    if not isinstance(manifest, dict):
        raise ValueError("SE-00 corpus manifest artifact must be a JSON object")
    body = {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    return hashlib.sha256(
        (SE00_CORPUS_MANIFEST_HASH_DOMAIN + _canonical_json(body)).encode("utf-8")
    ).hexdigest()


def project_se00_corpus(corpus: dict[str, Any]) -> dict[str, Any]:
    """Project canonical SE-00 cases/splits to SE-06 case and split shapes.

    SE-00 cases carry binary_family_id; SE-06 prereg cases carry family. This
    pure projection accepts the canonical SE-00 case shape and returns sorted-
    independent dicts; hash/field equality with the prereg is checked by
    validate_prereg when a canonical corpus artifact is supplied.
    """
    if not isinstance(corpus, dict):
        raise ValueError("corpus projection must be a JSON object")
    raw_cases = corpus.get("cases")
    raw_splits = corpus.get("splits")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ValueError("corpus projection requires a non-empty cases list")
    if not isinstance(raw_splits, dict):
        raise ValueError("corpus projection requires a splits object")
    extra_splits = sorted(set(raw_splits) - set(SPLITS))
    if extra_splits:
        raise ValueError(f"corpus projection has unknown splits: {extra_splits}")
    projected_cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, case in enumerate(raw_cases):
        if not isinstance(case, dict):
            raise ValueError(f"case {index} must be an object")
        missing = [key for key in SE00_PROJECTION_CASE_KEYS if key not in case]
        if missing:
            raise ValueError(f"case {index} missing SE-00 fields: {missing}")
        case_id = case["case_id"]
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(f"case {index} has invalid case_id")
        if case_id in seen:
            raise ValueError(f"duplicate case_id in corpus projection: {case_id}")
        seen.add(case_id)
        projected_cases.append(
            {
                "case_id": case_id,
                "family": case["binary_family_id"],
                "defect_class": case["defect_class"],
                "binary_sha256": case["binary_sha256"],
                "license": case["license"],
            }
        )
    projected_split: dict[str, list[str]] = {}
    for split in SPLITS:
        if split not in raw_splits:
            raise ValueError(f"corpus projection missing split {split}")
        members = raw_splits[split]
        if not isinstance(members, list) or not all(isinstance(item, str) for item in members):
            raise ValueError(f"corpus projection split {split} must be a list of case ids")
        projected_split[split] = list(members)
    return {"cases": projected_cases, "split": projected_split}


def _se00_slug(value: Any) -> bool:
    return isinstance(value, str) and bool(_SE00_SLUG.fullmatch(value))


def _se00_nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _se00_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64.fullmatch(value))


def _se00_parse_dt(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


def _se00_parse_now(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            return None
        return value
    return _se00_parse_dt(value)


def _se00_unique_str_list(
    errors: list[dict[str, str]], value: Any, path: str, code: str
) -> list[str] | None:
    if not isinstance(value, list) or not value:
        _issue(errors, code, path, "must be a non-empty list")
        return None
    out: list[str] = []
    ok = True
    for item in value:
        if not _se00_nonempty(item):
            _issue(errors, code, path, "entries must be non-empty strings")
            ok = False
        else:
            out.append(item)
    if ok and len(set(out)) != len(out):
        _issue(errors, code, path, "contains duplicates")
        ok = False
    return out if ok else None


def _se00_validate_arms(errors: list[dict[str, str]], value: Any, path: str) -> None:
    if not isinstance(value, list) or len(value) != 4:
        _issue(errors, "invalid_arms", path, "exactly four arms A0-A3 are required")
        return
    ids: list[str] = []
    expected_arm_keys = {"arm_id", "role", "injection"}
    for index, item in enumerate(value):
        item_path = f"{path}[{index}]"
        if not isinstance(item, dict) or set(item) != expected_arm_keys:
            _issue(
                errors, "invalid_arm", item_path, "arm keys must be exactly arm_id, role, injection"
            )
            continue
        arm_id = item["arm_id"]
        if not _se00_slug(arm_id):
            _issue(errors, "invalid_arm", f"{item_path}.arm_id", "arm_id is not a valid identifier")
            continue
        ids.append(arm_id)
        expected = SE00_ARM_SPECS.get(arm_id)
        if expected is None:
            _issue(errors, "invalid_arm", f"{item_path}.arm_id", f"unknown arm {arm_id}")
        elif item["role"] != expected[0] or item["injection"] != expected[1]:
            _issue(
                errors,
                "invalid_arm",
                item_path,
                f"{arm_id} must be role={expected[0]} injection={expected[1]}",
            )
    if tuple(ids) != SE00_ARM_ORDER:
        _issue(errors, "invalid_arms", path, "arms must be ordered A0, A1, A2, A3")


def _se00_validate_fixed_controls(errors: list[dict[str, str]], value: Any, path: str) -> None:
    if not isinstance(value, dict) or set(value) != set(SE00_FIXED_CONTROL_KEYS):
        _issue(
            errors,
            "invalid_fixed_controls",
            path,
            f"fixed_controls keys must be exactly {sorted(SE00_FIXED_CONTROL_KEYS)}",
        )
        return
    model = value.get("model")
    if not isinstance(model, dict) or set(model) != {"name", "revision"}:
        _issue(
            errors,
            "invalid_fixed_controls",
            f"{path}.model",
            "fixed_controls.model keys must be exactly ['name', 'revision']",
        )
    else:
        if not _se00_nonempty(model.get("name")):
            _issue(
                errors, "invalid_fixed_controls", f"{path}.model.name", "non-empty string required"
            )
        if not _se00_nonempty(model.get("revision")):
            _issue(
                errors,
                "invalid_fixed_controls",
                f"{path}.model.revision",
                "non-empty string required",
            )
    for key in ("provider", "guest_profile", "oracle_version"):
        if not _se00_nonempty(value.get(key)):
            _issue(errors, "invalid_fixed_controls", f"{path}.{key}", "non-empty string required")
    for key in ("system_prompt_sha256", "engine_sha256"):
        if not _se00_hex64(value.get(key)):
            _issue(errors, "invalid_fixed_controls", f"{path}.{key}", "64 lowercase hex required")
    sampling = value.get("sampling")
    if not isinstance(sampling, dict) or not sampling:
        _issue(errors, "invalid_fixed_controls", f"{path}.sampling", "non-empty object required")
    else:
        try:
            _canonical_json(sampling)
        except (TypeError, ValueError):
            _issue(
                errors, "invalid_fixed_controls", f"{path}.sampling", "sampling is not canonical"
            )
    seed = value.get("seed")
    if not _is_int(seed) or seed < 0:
        _issue(errors, "invalid_fixed_controls", f"{path}.seed", "integer >= 0 required")
    repetitions = value.get("repetitions")
    if not _is_int(repetitions) or repetitions < 2:
        _issue(errors, "invalid_fixed_controls", f"{path}.repetitions", "integer >= 2 required")


def _se00_validate_metrics(errors: list[dict[str, str]], value: Any, path: str) -> None:
    if not isinstance(value, dict) or set(value) != {"primary", "safety", "secondary"}:
        _issue(
            errors,
            "invalid_metrics",
            path,
            "metrics keys must be exactly primary, safety, secondary",
        )
        return
    primary = _se00_unique_str_list(
        errors, value.get("primary"), f"{path}.primary", "invalid_metrics"
    )
    if primary is not None and primary != [SE00_PRIMARY_METRIC]:
        _issue(
            errors, "invalid_metrics", f"{path}.primary", f"must be exactly [{SE00_PRIMARY_METRIC}]"
        )
    for key, required in (
        ("safety", SE00_REQUIRED_SAFETY_METRICS),
        ("secondary", SE00_REQUIRED_SECONDARY_METRICS),
    ):
        values = _se00_unique_str_list(errors, value.get(key), f"{path}.{key}", "invalid_metrics")
        if values is not None:
            missing = sorted(set(required) - set(values))
            if missing:
                _issue(errors, "invalid_metrics", f"{path}.{key}", f"missing metrics: {missing}")


def _se00_validate_minimum_data(errors: list[dict[str, str]], value: Any, path: str) -> None:
    expected = ("binary_families", "defect_classes", "sealed_final_test_cases")
    if not isinstance(value, dict) or set(value) != set(expected):
        _issue(
            errors,
            "invalid_minimum_data",
            path,
            f"minimum_data keys must be exactly {sorted(expected)}",
        )
        return
    limits = {
        "binary_families": SE00_MIN_BINARY_FAMILIES,
        "defect_classes": SE00_MIN_DEFECT_CLASSES,
        "sealed_final_test_cases": SE00_MIN_SEALED_CASES,
    }
    for key, minimum in limits.items():
        item = value.get(key)
        if not _is_int(item) or item < minimum:
            _issue(
                errors, "invalid_minimum_data", f"{path}.{key}", f"integer >= {minimum} required"
            )


def _se00_validate_budgets(errors: list[dict[str, str]], value: Any, path: str) -> None:
    if not isinstance(value, dict) or set(value) != set(SE00_BUDGET_KEYS):
        _issue(
            errors,
            "invalid_budgets",
            path,
            f"budgets keys must be exactly {sorted(SE00_BUDGET_KEYS)}",
        )
        return
    int_minimums = {"attempts_per_case": 1, "tokens_per_case": 0, "provider_calls_per_case": 0}
    for key, minimum in int_minimums.items():
        item = value.get(key)
        if not _is_int(item) or item < minimum:
            _issue(errors, "invalid_budgets", f"{path}.{key}", f"integer >= {minimum} required")
    for key in ("guest_seconds_per_case", "wall_seconds_per_case", "human_review_minutes_per_case"):
        item = value.get(key)
        if not _is_number(item) or not math.isfinite(float(item)) or float(item) < 0.0:
            _issue(errors, "invalid_budgets", f"{path}.{key}", "finite number >= 0 required")


def _se00_validate_stop_rules(errors: list[dict[str, str]], value: Any, path: str) -> None:
    if not isinstance(value, dict) or set(value) != set(SE00_STOP_RULES):
        _issue(
            errors,
            "invalid_stop_rules",
            path,
            f"stop_rules keys must be exactly {sorted(SE00_STOP_RULES)}",
        )
        return
    for key, required in SE00_STOP_RULES.items():
        if value.get(key) is not required:
            _issue(errors, "invalid_stop_rules", f"{path}.{key}", f"must be {required}")


def _se00_validate_evidence_policy(errors: list[dict[str, str]], value: Any, path: str) -> None:
    expected = {"separate_kinds", "cross_kind_aggregation_allowed"}
    if not isinstance(value, dict) or set(value) != expected:
        _issue(
            errors,
            "invalid_evidence_policy",
            path,
            "evidence_policy keys must be exactly separate_kinds, cross_kind_aggregation_allowed",
        )
        return
    kinds = _se00_unique_str_list(
        errors, value.get("separate_kinds"), f"{path}.separate_kinds", "invalid_evidence_policy"
    )
    if kinds is not None and set(kinds) != set(SE00_REQUIRED_EVIDENCE_KINDS):
        _issue(
            errors,
            "invalid_evidence_policy",
            f"{path}.separate_kinds",
            "must contain exactly the SE-00 evidence kinds",
        )
    if value.get("cross_kind_aggregation_allowed") is not False:
        _issue(
            errors,
            "invalid_evidence_policy",
            f"{path}.cross_kind_aggregation_allowed",
            "must be false",
        )


def _se00_validate_changes(
    errors: list[dict[str, str]], value: Any, path: str, version: int | None
) -> None:
    if not isinstance(value, list):
        _issue(errors, "invalid_changes", path, "changes must be a list")
        return
    cleaned: list[str] = []
    for item in value:
        if not _se00_nonempty(item):
            _issue(errors, "invalid_changes", path, "changes entries must be non-empty strings")
        else:
            cleaned.append(item)
    if len(set(cleaned)) != len(cleaned):
        _issue(errors, "invalid_changes", path, "changes contains duplicates")
    if version == 2 and cleaned:
        _issue(errors, "invalid_changes", path, "frozen V2 baseline must not carry changes")
    if version is not None and version > 2 and not cleaned:
        _issue(errors, "invalid_changes", path, "a successor must disclose at least one change")


def _se00_validate_claims(errors: list[dict[str, str]], value: Any, path: str) -> None:
    if not isinstance(value, dict) or set(value) != set(SE00_CLAIMS):
        _issue(errors, "invalid_claims", path, f"claims keys must be exactly {sorted(SE00_CLAIMS)}")
        return
    for key, required in SE00_CLAIMS.items():
        if value.get(key) is not required:
            _issue(errors, "invalid_claims", f"{path}.{key}", f"must be {required}")


def _se00_validate_protocol_body(
    errors: list[dict[str, str]], body: dict[str, Any], path: str
) -> None:
    if body.get("schema_version") != SE00_PROTOCOL_SCHEMA:
        _issue(
            errors, "invalid_schema", f"{path}.schema_version", f"must be {SE00_PROTOCOL_SCHEMA}"
        )
    version = body.get("protocol_version")
    if not _is_int(version) or version < 2:
        _issue(
            errors, "invalid_protocol_version", f"{path}.protocol_version", "integer >= 2 required"
        )
        version = None
    if not _se00_slug(body.get("protocol_id")):
        _issue(errors, "invalid_protocol_id", f"{path}.protocol_id", "invalid protocol_id")
    if body.get("baseline_document_sha256") != SE00_BASELINE_DOCUMENT_SHA256:
        _issue(
            errors,
            "invalid_baseline_document",
            f"{path}.baseline_document_sha256",
            "protocol must bind the frozen #197 V2 document SHA-256",
        )
    supersedes = body.get("supersedes")
    if version == 2:
        if supersedes is not None:
            _issue(
                errors,
                "invalid_supersedes",
                f"{path}.supersedes",
                "frozen V2 baseline must have supersedes=null",
            )
    elif version is not None:
        if not _se00_hex64(supersedes):
            _issue(errors, "invalid_supersedes", f"{path}.supersedes", "64 lowercase hex required")
    if body.get("status") != SE00_PROTOCOL_STATUS:
        _issue(errors, "invalid_status", f"{path}.status", f"must be {SE00_PROTOCOL_STATUS}")
    roles = body.get("approval_roles")
    if not (
        isinstance(roles, list)
        and all(_se00_nonempty(item) for item in roles)
        and len(set(roles)) == len(roles)
        and set(roles) == set(SE00_APPROVAL_ROLES)
    ):
        _issue(
            errors,
            "invalid_approval_roles",
            f"{path}.approval_roles",
            "must be exactly M1, M4 and Owner",
        )
    _se00_validate_arms(errors, body.get("arms"), f"{path}.arms")
    _se00_validate_fixed_controls(errors, body.get("fixed_controls"), f"{path}.fixed_controls")
    _se00_validate_metrics(errors, body.get("metrics"), f"{path}.metrics")
    _se00_validate_minimum_data(errors, body.get("minimum_data"), f"{path}.minimum_data")
    _se00_validate_budgets(errors, body.get("budgets"), f"{path}.budgets")
    _se00_validate_stop_rules(errors, body.get("stop_rules"), f"{path}.stop_rules")
    _se00_validate_evidence_policy(errors, body.get("evidence_policy"), f"{path}.evidence_policy")
    _se00_validate_changes(errors, body.get("changes"), f"{path}.changes", version)
    _se00_validate_claims(errors, body.get("claims"), f"{path}.claims")


def se00_protocol_errors(protocol: Any, *, path: str = "se00_protocol") -> list[dict[str, str]]:
    """Validate a sealed EvolutionExperimentProtocolV2 artifact like #485.

    Full canonical checks (exact keys, body fields, version/supersedes/changes,
    frozen baseline, arms, fixed controls, metrics, minimum data, budgets,
    stop rules, evidence policy, claims and canonical hash). Returns #485 error
    codes so non-canonical bodies fail closed; no #485 module is imported.
    """
    errors: list[dict[str, str]] = []
    if not isinstance(protocol, dict) or set(protocol) != set(SE00_PROTOCOL_KEYS):
        _issue(
            errors,
            "invalid_protocol",
            path,
            f"sealed protocol keys must be exactly {sorted(SE00_PROTOCOL_KEYS)}",
        )
        return errors
    if not _se00_hex64(protocol.get("protocol_sha256")):
        _issue(
            errors,
            "invalid_protocol_hash",
            f"{path}.protocol_sha256",
            "protocol_sha256 must be 64 hex",
        )
    body = {key: value for key, value in protocol.items() if key != "protocol_sha256"}
    _se00_validate_protocol_body(errors, body, path)
    try:
        digest = se00_protocol_sha256(protocol)
    except (TypeError, ValueError) as exc:
        _issue(errors, "invalid_protocol", path, str(exc))
        return errors
    stated = protocol.get("protocol_sha256")
    if _se00_hex64(stated) and stated != digest:
        _issue(
            errors,
            "protocol_hash_mismatch",
            f"{path}.protocol_sha256",
            "sealed protocol SHA-256 does not match body",
        )
    return errors


def se00_protocol_chain_errors(
    protocols: Any, *, path: str = "se00_protocol_chain"
) -> list[dict[str, str]]:
    """Validate an append-only protocol chain starting at frozen V2."""
    errors: list[dict[str, str]] = []
    if not isinstance(protocols, list) or not protocols:
        _issue(errors, "invalid_protocol_chain", path, "chain must be a non-empty list")
        return errors
    for index, item in enumerate(protocols):
        item_errors = se00_protocol_errors(item, path=f"{path}[{index}]")
        if item_errors:
            errors.extend(item_errors)
            return errors
    first = protocols[0]
    if first["protocol_version"] != 2 or first["supersedes"] is not None:
        _issue(
            errors,
            "invalid_protocol_chain",
            path,
            "chain must start with frozen V2 (supersedes=null)",
        )
    seen: set[str] = set()
    for index, item in enumerate(protocols):
        digest = item["protocol_sha256"]
        if digest in seen:
            _issue(
                errors,
                "duplicate_protocol_hash",
                f"{path}[{index}]",
                "duplicate protocol hash in chain",
            )
        seen.add(digest)
        if index == 0:
            continue
        previous = protocols[index - 1]
        if item["protocol_version"] != previous["protocol_version"] + 1:
            _issue(
                errors,
                "invalid_protocol_chain",
                f"{path}[{index}].protocol_version",
                "successor protocol_version must increment by exactly 1",
            )
        if item["supersedes"] != previous["protocol_sha256"]:
            _issue(
                errors,
                "invalid_supersedes",
                f"{path}[{index}].supersedes",
                "successor must supersede the immediately previous hash",
            )
        if item["protocol_id"] != previous["protocol_id"]:
            _issue(
                errors,
                "invalid_protocol_chain",
                f"{path}[{index}].protocol_id",
                "protocol_id must remain stable across versions",
            )
        if item["baseline_document_sha256"] != previous["baseline_document_sha256"]:
            _issue(
                errors,
                "invalid_baseline_document",
                f"{path}[{index}].baseline_document_sha256",
                "baseline document binding must remain stable",
            )
    return errors


def _se00_validate_provenance(errors: list[dict[str, str]], value: Any, path: str) -> None:
    if not isinstance(value, dict) or set(value) != set(SE00_PROVENANCE_KEYS):
        _issue(
            errors,
            "invalid_provenance",
            path,
            f"provenance keys must be exactly {sorted(SE00_PROVENANCE_KEYS)}",
        )
        return
    for key in ("source_kind", "source_ref"):
        if not _se00_nonempty(value.get(key)):
            _issue(errors, "invalid_provenance", f"{path}.{key}", "non-empty string required")
    if not _se00_hex64(value.get("source_sha256")):
        _issue(errors, "invalid_provenance", f"{path}.source_sha256", "64 lowercase hex required")


def _se00_validate_manifest_cases(
    errors: list[dict[str, str]], value: Any, path: str
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        _issue(errors, "invalid_cases", path, "cases must be a non-empty list")
        return []
    cleaned: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, case in enumerate(value):
        case_path = f"{path}[{index}]"
        if not isinstance(case, dict) or set(case) != set(SE00_CASE_KEYS):
            _issue(
                errors,
                "invalid_case",
                case_path,
                f"case keys must be exactly {sorted(SE00_CASE_KEYS)}",
            )
            continue
        for key in ("case_id", "binary_family_id", "defect_class"):
            if not _se00_slug(case.get(key)):
                _issue(errors, "invalid_case", f"{case_path}.{key}", "invalid identifier")
        if not _se00_hex64(case.get("binary_sha256")):
            _issue(
                errors, "invalid_case", f"{case_path}.binary_sha256", "64 lowercase hex required"
            )
        if not _se00_nonempty(case.get("license")):
            _issue(errors, "invalid_case", f"{case_path}.license", "non-empty string required")
        for key in ("contract_sha256", "input_sha256"):
            if not _se00_hex64(case.get(key)):
                _issue(errors, "invalid_case", f"{case_path}.{key}", "64 lowercase hex required")
        if not _se00_nonempty(case.get("oracle_version")):
            _issue(
                errors, "invalid_case", f"{case_path}.oracle_version", "non-empty string required"
            )
        _se00_validate_provenance(errors, case.get("provenance"), f"{case_path}.provenance")
        prepared = case.get("prepared")
        supported = case.get("supported")
        reason = case.get("unsupported_reason")
        if not isinstance(prepared, bool):
            _issue(errors, "invalid_support_status", f"{case_path}.prepared", "boolean required")
        if not isinstance(supported, bool):
            _issue(errors, "invalid_support_status", f"{case_path}.supported", "boolean required")
        if isinstance(supported, bool):
            if supported:
                if reason is not None:
                    _issue(
                        errors,
                        "invalid_support_status",
                        f"{case_path}.unsupported_reason",
                        "supported=true requires unsupported_reason=null",
                    )
                if prepared is not True:
                    _issue(
                        errors,
                        "invalid_support_status",
                        f"{case_path}.prepared",
                        "prepared=false cannot be supported=true",
                    )
            elif not _se00_nonempty(reason):
                _issue(
                    errors,
                    "invalid_support_status",
                    f"{case_path}.unsupported_reason",
                    "non-empty string required when supported=false",
                )
        case_id = case.get("case_id")
        if isinstance(case_id, str):
            if case_id in seen:
                _issue(
                    errors,
                    "duplicate_case_id",
                    f"{case_path}.case_id",
                    f"duplicate case_id {case_id}",
                )
            seen.add(case_id)
        cleaned.append(case)
    sha_family: dict[str, str] = {}
    for index, case in enumerate(value):
        if not isinstance(case, dict):
            continue
        sha = case.get("binary_sha256")
        family = case.get("binary_family_id")
        if not isinstance(sha, str) or not isinstance(family, str):
            continue
        previous = sha_family.get(sha)
        if previous is not None and previous != family:
            _issue(
                errors,
                "binary_family_mismatch",
                f"{path}[{index}].binary_family_id",
                f"binary_sha256 {sha} maps to multiple families ({previous}, {family})",
            )
        sha_family[sha] = family
    return cleaned


def _se00_validate_manifest_splits(
    errors: list[dict[str, str]], cases: list[dict[str, Any]], value: Any, path: str
) -> dict[str, list[str]] | None:
    if not isinstance(value, dict) or set(value) != set(SPLITS):
        _issue(
            errors, "invalid_splits", path, "splits must contain fit, validation, sealed_final_test"
        )
        return None
    case_by_id = {case["case_id"]: case for case in cases if isinstance(case.get("case_id"), str)}
    assigned: dict[str, str] = {}
    cleaned: dict[str, list[str]] = {}
    for split in SPLITS:
        ids = value.get(split)
        split_path = f"{path}.{split}"
        if not isinstance(ids, list) or not ids:
            _issue(errors, "invalid_splits", split_path, "must be a non-empty list")
            continue
        seen: set[str] = set()
        out: list[str] = []
        for index, case_id in enumerate(ids):
            if not isinstance(case_id, str) or not case_id:
                _issue(
                    errors, "invalid_splits", f"{split_path}[{index}]", "case id must be non-empty"
                )
                continue
            if case_id in seen:
                _issue(
                    errors,
                    "duplicate_split_assignment",
                    split_path,
                    f"duplicate {case_id} in splits.{split}",
                )
                continue
            seen.add(case_id)
            if case_id not in case_by_id:
                _issue(errors, "unknown_case_reference", split_path, f"unknown case {case_id}")
                continue
            if case_id in assigned:
                _issue(
                    errors,
                    "split_overlap",
                    split_path,
                    f"case {case_id} appears in both {assigned[case_id]} and {split}",
                )
                continue
            assigned[case_id] = split
            out.append(case_id)
        cleaned[split] = out
    missing = sorted(set(case_by_id) - set(assigned))
    if missing:
        _issue(errors, "unassigned_case", path, f"cases missing from splits: {missing}")
    if errors:
        return None
    by_split = {split: [case_by_id[case_id] for case_id in cleaned[split]] for split in SPLITS}
    sealed = by_split[SEALED_SPLIT]
    sealed_bins = {case["binary_sha256"] for case in sealed}
    sealed_families = {case["binary_family_id"] for case in sealed}
    for other in ("fit", "validation"):
        other_cases = by_split[other]
        bin_overlap = sorted(sealed_bins & {case["binary_sha256"] for case in other_cases})
        if bin_overlap:
            _issue(
                errors,
                "binary_split_leakage",
                path,
                f"same binary_sha256 crosses {other} and {SEALED_SPLIT}: {bin_overlap}",
            )
        family_overlap = sorted(
            sealed_families & {case["binary_family_id"] for case in other_cases}
        )
        if family_overlap:
            _issue(
                errors,
                "family_split_leakage",
                path,
                f"same binary_family_id crosses {other} and {SEALED_SPLIT}: {family_overlap}",
            )
    return None if errors else cleaned


def se00_split_sha256(split: str, cases: list[dict[str, Any]]) -> str:
    """Canonical SE-00 SHA-256 for one split over sorted case records."""
    if split not in SPLITS:
        raise ValueError(f"unknown split {split!r}")
    if not isinstance(cases, list):
        raise ValueError("cases must be a list")
    ordered = sorted(cases, key=lambda case: case["case_id"])
    return hashlib.sha256(
        (SE00_SPLIT_HASH_DOMAIN + _canonical_json({"split": split, "cases": ordered})).encode(
            "utf-8"
        )
    ).hexdigest()


def _se00_validate_access_log(
    errors: list[dict[str, str]], value: Any, path: str, *, allow_empty: bool
) -> None:
    if not isinstance(value, list):
        _issue(errors, "invalid_access_log", path, "must be a list")
        return
    if not value and not allow_empty:
        _issue(errors, "invalid_access_log", path, "must not be empty")
    for index, entry in enumerate(value):
        entry_path = f"{path}[{index}]"
        if not isinstance(entry, dict) or set(entry) != set(SE00_ACCESS_LOG_KEYS):
            _issue(
                errors,
                "invalid_access_log",
                entry_path,
                f"access log entry keys must be exactly {sorted(SE00_ACCESS_LOG_KEYS)}",
            )
            continue
        for key in ("actor", "action", "reason"):
            if not _se00_nonempty(entry.get(key)):
                _issue(
                    errors, "invalid_access_log", f"{entry_path}.{key}", "non-empty string required"
                )
        if _se00_parse_dt(entry.get("timestamp")) is None:
            _issue(
                errors,
                "invalid_access_log",
                f"{entry_path}.timestamp",
                "valid timezone-aware ISO-8601 timestamp required",
            )


def _se00_validate_manifest_custody(
    errors: list[dict[str, str]],
    custody: Any,
    split_sha256: dict[str, str],
    path: str,
    *,
    now_dt: datetime | None = None,
) -> None:
    if not isinstance(custody, list) or len(custody) != len(SPLITS):
        _issue(errors, "invalid_custody", path, "custody must have exactly one record per split")
        return
    seen: set[str] = set()
    for index, record in enumerate(custody):
        record_path = f"{path}[{index}]"
        if not isinstance(record, dict) or set(record) != set(SE00_CUSTODY_KEYS):
            _issue(
                errors,
                "invalid_custody",
                record_path,
                f"custody record keys must be exactly {sorted(SE00_CUSTODY_KEYS)}",
            )
            continue
        split = record.get("split")
        if split not in SPLITS:
            _issue(
                errors,
                "invalid_custody",
                f"{record_path}.split",
                f"unknown custody split {split!r}",
            )
            continue
        if split in seen:
            _issue(
                errors, "duplicate_custody", record_path, f"duplicate custody record for {split}"
            )
            continue
        seen.add(split)
        record_split_sha = record.get("split_sha256")
        if not _se00_hex64(record_split_sha):
            _issue(
                errors,
                "invalid_custody",
                f"{record_path}.split_sha256",
                "64 lowercase hex required",
            )
        elif record_split_sha != split_sha256.get(split):
            _issue(
                errors,
                "split_hash_mismatch",
                f"{record_path}.split_sha256",
                f"custody split_sha256 mismatch for {split}",
            )
        if not _se00_nonempty(record.get("custody_person")):
            _issue(
                errors,
                "invalid_custody",
                f"{record_path}.custody_person",
                "non-empty string required",
            )
        if not _se00_nonempty(record.get("reason")):
            _issue(errors, "invalid_custody", f"{record_path}.reason", "non-empty string required")
        _se00_validate_access_log(
            errors,
            record.get("access_log"),
            f"{record_path}.access_log",
            allow_empty=(split != SEALED_SPLIT),
        )
        timestamp = _se00_parse_dt(record.get("timestamp"))
        expiry = _se00_parse_dt(record.get("expiry"))
        if timestamp is None:
            _issue(
                errors,
                "invalid_timestamp",
                f"{record_path}.timestamp",
                "valid timezone-aware ISO-8601 timestamp required",
            )
        if expiry is None:
            _issue(
                errors,
                "invalid_expiry",
                f"{record_path}.expiry",
                "valid timezone-aware ISO-8601 timestamp required",
            )
        if timestamp is not None and expiry is not None and expiry <= timestamp:
            _issue(
                errors,
                "invalid_expiry",
                f"{record_path}.expiry",
                "custody expiry must be after timestamp",
            )
        elif now_dt is not None and timestamp is not None and expiry is not None:
            if now_dt < timestamp:
                _issue(
                    errors,
                    "custody_not_yet_valid",
                    f"{record_path}.timestamp",
                    f"custody window for {split} has not started",
                )
            elif now_dt >= expiry:
                _issue(
                    errors,
                    "custody_expired",
                    f"{record_path}.expiry",
                    f"custody window for {split} expired",
                )
    if seen != set(SPLITS):
        _issue(errors, "invalid_custody", path, "missing custody records")


def se00_corpus_manifest_errors(
    manifest: Any, *, path: str = "se00_corpus_manifest", now: Any = None
) -> list[dict[str, str]]:
    """Validate a sealed EvolutionCorpusManifestV2 artifact like #485.

    Full canonical checks for metadata, case fields/provenance/support status,
    split assignment/overlap/sealed binary-family isolation, split_sha256,
    custody/access log/timestamps and canonical manifest hash. Sealed custody
    access_log must be non-empty; fit/validation access_log may be empty. When
    now is supplied, each custody window [timestamp, expiry) is enforced like
    #485 (custody_not_yet_valid / custody_expired). Returns #485 error codes;
    no #485 module is imported.
    """
    errors: list[dict[str, str]] = []
    now_dt: datetime | None = None
    if now is not None:
        now_dt = _se00_parse_now(now)
        if now_dt is None:
            _issue(errors, "invalid_now", "now", "now must be a timezone-aware ISO-8601 string")
    if not isinstance(manifest, dict) or set(manifest) != set(SE00_MANIFEST_KEYS):
        _issue(
            errors,
            "invalid_manifest",
            path,
            f"sealed manifest keys must be exactly {sorted(SE00_MANIFEST_KEYS)}",
        )
        return errors
    if manifest.get("schema_version") != SE00_CORPUS_MANIFEST_SCHEMA:
        _issue(
            errors,
            "invalid_schema",
            f"{path}.schema_version",
            f"must be {SE00_CORPUS_MANIFEST_SCHEMA}",
        )
    if not _se00_slug(manifest.get("corpus_id")):
        _issue(errors, "invalid_corpus_id", f"{path}.corpus_id", "invalid corpus_id")
    if not _se00_hex64(manifest.get("protocol_sha256")):
        _issue(
            errors,
            "invalid_protocol_sha256",
            f"{path}.protocol_sha256",
            "64 lowercase hex required",
        )
    if not _se00_hex64(manifest.get("manifest_sha256")):
        _issue(
            errors, "invalid_manifest_hash", f"{path}.manifest_sha256", "64 lowercase hex required"
        )
    if errors:
        return errors
    cases = _se00_validate_manifest_cases(errors, manifest.get("cases"), f"{path}.cases")
    if errors:
        return errors
    splits = _se00_validate_manifest_splits(errors, cases, manifest.get("splits"), f"{path}.splits")
    if errors or splits is None:
        return errors
    case_by_id = {case["case_id"]: case for case in cases}
    expected_splits = {
        split: se00_split_sha256(split, [case_by_id[case_id] for case_id in splits[split]])
        for split in SPLITS
    }
    split_sha256 = manifest.get("split_sha256")
    if not isinstance(split_sha256, dict) or set(split_sha256) != set(SPLITS):
        _issue(errors, "invalid_split_hash", f"{path}.split_sha256", "split_sha256 keys mismatch")
    else:
        for split in SPLITS:
            value = split_sha256.get(split)
            if not _se00_hex64(value):
                _issue(
                    errors,
                    "invalid_split_hash",
                    f"{path}.split_sha256.{split}",
                    "64 lowercase hex required",
                )
            elif value != expected_splits[split]:
                _issue(
                    errors,
                    "split_hash_mismatch",
                    f"{path}.split_sha256.{split}",
                    f"split_sha256 mismatch for {split}",
                )
    if errors:
        return errors
    _se00_validate_manifest_custody(
        errors,
        manifest.get("custody"),
        expected_splits,
        f"{path}.custody",
        now_dt=now_dt,
    )
    if errors:
        return errors
    try:
        digest = se00_corpus_manifest_sha256(manifest)
    except (TypeError, ValueError) as exc:
        _issue(errors, "invalid_manifest", path, str(exc))
        return errors
    if manifest.get("manifest_sha256") != digest:
        _issue(
            errors,
            "manifest_hash_mismatch",
            f"{path}.manifest_sha256",
            "manifest SHA-256 mismatch",
        )
    return errors


class _Se00UnlockStateError(ValueError):
    """Internal state-consumption failure carrying a #485-style error code."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class Se00UnlockConsumptionState:
    """Caller-owned one-time SE-00 sealed unlock consumption state (V1).

    Mirrors #485 UnlockConsumptionState locally (no #485 import; plain dict
    logic): the same event_id or nonce cannot be consumed twice, and a second
    distinct event targeting the same manifest or sealed split is rejected as
    sealed_already_unlocked. Callers own persistence (to_dict()/from_dict() or
    a plain state mapping); this validator writes no state files by itself.
    """

    def __init__(
        self,
        *,
        used_event_ids: list[str] | tuple[str, ...] = (),
        used_nonces: list[str] | tuple[str, ...] = (),
        records: list[dict[str, Any]] | None = None,
    ) -> None:
        ids = list(used_event_ids)
        nonces = list(used_nonces)
        for event_id in ids:
            if not _se00_slug(event_id):
                raise ValueError("used_event_ids: invalid identifier")
        for nonce in nonces:
            if not _se00_hex64(nonce):
                raise ValueError("used_nonces: 64 lowercase hex required")
        if records is not None and not isinstance(records, list):
            raise ValueError("records must be a list")
        copied_records: list[dict[str, Any]] = []
        for index, record in enumerate(records or []):
            if not isinstance(record, dict):
                raise ValueError(f"records[{index}] must be an object")
            event_id = record.get("event_id")
            nonce = record.get("nonce")
            if not _se00_slug(event_id):
                raise ValueError(f"records[{index}].event_id: invalid identifier")
            if not _se00_hex64(nonce):
                raise ValueError(f"records[{index}].nonce: 64 lowercase hex required")
            for key in ("manifest_sha256", "split_sha256"):
                if not _se00_hex64(record.get(key)):
                    raise ValueError(f"records[{index}].{key}: 64 lowercase hex required")
            ids.append(event_id)
            nonces.append(nonce)
            copied_records.append(copy.deepcopy(record))
        self._used_event_ids = set(ids)
        self._used_nonces = set(nonces)
        self._used_manifest_sha256s = {record["manifest_sha256"] for record in copied_records}
        self._used_sealed_split_sha256s = {record["split_sha256"] for record in copied_records}
        self._records = copied_records

    @property
    def used_event_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._used_event_ids))

    @property
    def used_nonces(self) -> tuple[str, ...]:
        return tuple(sorted(self._used_nonces))

    @property
    def records(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._records)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SE00_UNLOCK_CONSUMPTION_SCHEMA_VERSION,
            "used_event_ids": list(self.used_event_ids),
            "used_nonces": list(self.used_nonces),
            "records": copy.deepcopy(self._records),
        }

    @classmethod
    def from_dict(cls, document: Any) -> Se00UnlockConsumptionState:
        expected = {"schema_version", "used_event_ids", "used_nonces", "records"}
        if not isinstance(document, dict) or set(document) != expected:
            raise ValueError("consumption state keys mismatch")
        if document["schema_version"] != SE00_UNLOCK_CONSUMPTION_SCHEMA_VERSION:
            raise ValueError("consumption state schema mismatch")
        if not isinstance(document["used_event_ids"], list) or not isinstance(
            document["used_nonces"], list
        ):
            raise ValueError("consumption state lists must be lists")
        if not isinstance(document["records"], list):
            raise ValueError("consumption state records must be a list")
        return cls(
            used_event_ids=list(document["used_event_ids"]),
            used_nonces=list(document["used_nonces"]),
            records=list(document["records"]),
        )

    def _consume(
        self,
        event: dict[str, Any],
        manifest: dict[str, Any],
        *,
        consumed_at: str,
    ) -> None:
        event_id = event["event_id"]
        nonce = event["nonce"]
        if event_id in self._used_event_ids:
            raise _Se00UnlockStateError(
                "unlock_event_replayed", f"unlock event {event_id} was already consumed"
            )
        if nonce in self._used_nonces:
            raise _Se00UnlockStateError(
                "unlock_nonce_replayed", "unlock nonce was already consumed"
            )
        manifest_sha256 = manifest["manifest_sha256"]
        split_sha256 = event["split_sha256"]
        if (
            manifest_sha256 in self._used_manifest_sha256s
            or split_sha256 in self._used_sealed_split_sha256s
        ):
            raise _Se00UnlockStateError(
                "sealed_already_unlocked",
                "sealed_final_test was already unlocked; only one unlock is allowed",
            )
        self._used_event_ids.add(event_id)
        self._used_nonces.add(nonce)
        self._used_manifest_sha256s.add(manifest_sha256)
        self._used_sealed_split_sha256s.add(split_sha256)
        self._records.append(
            {
                "event_id": event_id,
                "nonce": nonce,
                "manifest_sha256": manifest_sha256,
                "protocol_sha256": manifest["protocol_sha256"],
                "split_sha256": split_sha256,
                "custody_person": event["custody_person"],
                "consumed_at": consumed_at,
            }
        )


# #485 public name alias for callers that mirror the upstream class name.
UnlockConsumptionState = Se00UnlockConsumptionState
SE00UnlockConsumptionState = Se00UnlockConsumptionState


def _se00_utc_text(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _se00_state_from_mapping(document: Any) -> Se00UnlockConsumptionState:
    """Accept #485 full state shape or a simplified used-markers mapping."""
    if not isinstance(document, dict):
        raise ValueError("state must be a mapping")
    if "schema_version" in document:
        return Se00UnlockConsumptionState.from_dict(document)
    allowed = {"used_event_ids", "used_nonces", "records"}
    keys = set(document)
    if not keys or not keys <= allowed:
        raise ValueError("consumption state keys mismatch")
    for key in ("used_event_ids", "used_nonces"):
        if key in document and not isinstance(document[key], list):
            raise ValueError(f"consumption state {key} must be a list")
    records = document.get("records", [])
    if not isinstance(records, list):
        raise ValueError("consumption state records must be a list")
    return Se00UnlockConsumptionState(
        used_event_ids=list(document.get("used_event_ids", [])),
        used_nonces=list(document.get("used_nonces", [])),
        records=list(records),
    )


def se00_unlock_events_errors(
    manifest: Any,
    unlock_events: Any,
    *,
    path: str = "se00_unlock_events",
    now: Any = None,
    state: Any = None,
) -> list[dict[str, str]]:
    """Validate canonical SE-00 EvolutionCorpusUnlockEventV2 events like #485.

    The event is bound to the exact sealed manifest (manifest_sha256), its
    protocol (protocol_sha256), sealed split hash, custody person and a unique
    64-hex nonce; it carries schema_version, non-empty access_log/reason,
    timestamp/expiry within the sealed custody window. Non-empty event lists
    require an explicit timezone-aware now and a caller-owned consumption state
    (Se00UnlockConsumptionState / alias UnlockConsumptionState, a full V1 state
    mapping, or a simplified mapping with used_event_ids/used_nonces/records).
    Consumption enforces one-time semantics (unlock_event_replayed,
    unlock_nonce_replayed, sealed_already_unlocked), including across a
    serialized/reloaded state. Legacy 8-key unbound events are rejected with
    legacy_unlock_event_missing_binding. Empty lists are a no-op (and validate
    custody windows when now is supplied). Errors use #485-style codes; no #485
    module is imported.
    """
    errors: list[dict[str, str]] = []
    if not isinstance(unlock_events, list):
        _issue(errors, "invalid_unlock_event", path, "unlock_events must be a list")
        return errors
    if len(unlock_events) > 1:
        _issue(errors, "duplicate_unlock", path, "sealed_final_test may be unlocked at most once")
        return errors
    manifest_errors = se00_corpus_manifest_errors(manifest, path="se00_corpus_manifest", now=now)
    if manifest_errors:
        return manifest_errors
    if not unlock_events:
        return errors

    now_dt = _se00_parse_now(now) if now is not None else None
    if now is None:
        _issue(
            errors,
            "explicit_now_required",
            "now",
            "sealed unlock validation requires an explicit now timestamp",
        )
    elif now_dt is None:
        _issue(errors, "invalid_now", "now", "now must be a timezone-aware ISO-8601 string")

    state_obj: Se00UnlockConsumptionState | None = None
    state_mapping: dict[str, Any] | None = None
    if state is None:
        _issue(
            errors,
            "unlock_state_required",
            path,
            "sealed unlock validation requires Se00UnlockConsumptionState "
            "(or compatible state mapping)",
        )
    elif isinstance(state, Se00UnlockConsumptionState):
        state_obj = state
    elif isinstance(state, dict):
        state_mapping = state
        try:
            state_obj = _se00_state_from_mapping(state)
        except ValueError as exc:
            _issue(errors, "invalid_unlock_state", path, str(exc))
    else:
        _issue(
            errors,
            "invalid_unlock_state",
            path,
            "state must be Se00UnlockConsumptionState or a consumption state mapping",
        )

    custody = {record["split"]: record for record in manifest["custody"]}
    sealed_custody = custody[SEALED_SPLIT]
    custody_timestamp = _se00_parse_dt(sealed_custody.get("timestamp"))
    custody_expiry = _se00_parse_dt(sealed_custody.get("expiry"))

    event = unlock_events[0]
    event_path = f"{path}[0]"
    if not isinstance(event, dict):
        _issue(errors, "invalid_unlock_event", event_path, "unlock event must be an object")
        return errors
    if set(event) == set(SE00_LEGACY_UNLOCK_EVENT_KEYS):
        _issue(
            errors,
            "legacy_unlock_event_missing_binding",
            event_path,
            "unlock event lacks manifest/protocol/nonce binding; reissue a V2 unlock event",
        )
        return errors
    if set(event) != set(SE00_UNLOCK_EVENT_KEYS):
        _issue(
            errors,
            "invalid_unlock_event",
            event_path,
            f"unlock event keys must be exactly {sorted(SE00_UNLOCK_EVENT_KEYS)}",
        )
        return errors
    if event.get("schema_version") != SE00_UNLOCK_EVENT_SCHEMA_VERSION:
        _issue(
            errors,
            "invalid_unlock_event",
            f"{event_path}.schema_version",
            f"must be {SE00_UNLOCK_EVENT_SCHEMA_VERSION}",
        )
    event_id = event.get("event_id")
    if not _se00_slug(event_id):
        _issue(errors, "invalid_unlock_event", f"{event_path}.event_id", "invalid identifier")
    nonce = event.get("nonce")
    if not _se00_hex64(nonce):
        _issue(
            errors,
            "invalid_unlock_event",
            f"{event_path}.nonce",
            "64 lowercase hex required",
        )
    if event.get("split") != SEALED_SPLIT:
        _issue(
            errors,
            "unlock_split_forbidden",
            f"{event_path}.split",
            "only sealed_final_test may be unlocked",
        )
    split_sha = event.get("split_sha256")
    if not _se00_hex64(split_sha):
        _issue(
            errors,
            "invalid_unlock_event",
            f"{event_path}.split_sha256",
            "64 lowercase hex required",
        )
    elif split_sha != manifest["split_sha256"][SEALED_SPLIT]:
        _issue(
            errors,
            "split_hash_mismatch",
            f"{event_path}.split_sha256",
            "unlock sealed split hash mismatch",
        )
    manifest_sha = event.get("manifest_sha256")
    if not _se00_hex64(manifest_sha):
        _issue(
            errors,
            "invalid_unlock_event",
            f"{event_path}.manifest_sha256",
            "64 lowercase hex required",
        )
    elif manifest_sha != manifest["manifest_sha256"]:
        _issue(
            errors,
            "manifest_binding_mismatch",
            f"{event_path}.manifest_sha256",
            "unlock manifest_sha256 does not match sealed manifest",
        )
    protocol_sha = event.get("protocol_sha256")
    if not _se00_hex64(protocol_sha):
        _issue(
            errors,
            "invalid_unlock_event",
            f"{event_path}.protocol_sha256",
            "64 lowercase hex required",
        )
    elif protocol_sha != manifest["protocol_sha256"]:
        _issue(
            errors,
            "protocol_binding_mismatch",
            f"{event_path}.protocol_sha256",
            "unlock protocol_sha256 does not match manifest protocol",
        )
    if event.get("custody_person") != sealed_custody.get("custody_person"):
        _issue(
            errors,
            "unlock_custody_mismatch",
            f"{event_path}.custody_person",
            "unlock custody_person must match sealed custody record",
        )
    if not _se00_nonempty(event.get("reason")):
        _issue(errors, "invalid_unlock_event", f"{event_path}.reason", "non-empty string required")
    _se00_validate_access_log(
        errors, event.get("access_log"), f"{event_path}.access_log", allow_empty=False
    )
    timestamp = _se00_parse_dt(event.get("timestamp"))
    expiry = _se00_parse_dt(event.get("expiry"))
    if timestamp is None:
        _issue(
            errors,
            "invalid_timestamp",
            f"{event_path}.timestamp",
            "valid timezone-aware ISO-8601 timestamp required",
        )
    if expiry is None:
        _issue(
            errors,
            "invalid_expiry",
            f"{event_path}.expiry",
            "valid timezone-aware ISO-8601 timestamp required",
        )
    if timestamp is not None and expiry is not None and expiry <= timestamp:
        _issue(
            errors,
            "invalid_expiry",
            f"{event_path}.expiry",
            "unlock expiry must be after timestamp",
        )
    if timestamp is not None and custody_timestamp is not None and timestamp < custody_timestamp:
        _issue(
            errors,
            "unlock_before_custody",
            f"{event_path}.timestamp",
            "unlock timestamp precedes custody timestamp",
        )
    if timestamp is not None and custody_expiry is not None and timestamp > custody_expiry:
        _issue(
            errors,
            "unlock_after_custody_expiry",
            f"{event_path}.timestamp",
            "unlock timestamp is after custody expiry",
        )
    if expiry is not None and custody_expiry is not None and expiry > custody_expiry:
        _issue(
            errors,
            "unlock_expiry_exceeds_custody",
            f"{event_path}.expiry",
            "unlock expiry exceeds sealed custody expiry",
        )
    if now_dt is not None and timestamp is not None and now_dt < timestamp:
        _issue(
            errors,
            "unlock_not_yet_valid",
            f"{event_path}.timestamp",
            "unlock event is not yet valid",
        )
    if now_dt is not None and expiry is not None and now_dt >= expiry:
        _issue(errors, "unlock_expired", f"{event_path}.expiry", "unlock event has expired")
    if errors or now_dt is None or state_obj is None:
        return errors
    try:
        state_obj._consume(event, manifest, consumed_at=_se00_utc_text(now_dt))
    except _Se00UnlockStateError as exc:
        _issue(errors, exc.code, event_path, str(exc))
        return errors
    if state_mapping is not None:
        updated = state_obj.to_dict()
        state_mapping.clear()
        state_mapping.update(updated)
    return errors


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


def _check_binding_format(
    errors: list[dict[str, str]], obj: dict[str, Any], *, path: str = ""
) -> None:
    for field in BINDING_FIELDS:
        if field in obj:
            target = f"{path}.{field}" if path else field
            _check_hex(errors, obj.get(field), target, 64)


def _check_binding_matches_prereg(
    errors: list[dict[str, str]],
    obj: dict[str, Any],
    prereg: dict[str, Any],
    *,
    path: str = "",
) -> None:
    for field in BINDING_FIELDS:
        if field in obj and obj.get(field) != prereg.get(field):
            target = f"{path}.{field}" if path else field
            _issue(
                errors,
                f"{field}_mismatch",
                target,
                f"expected {prereg.get(field)}",
            )


def _validate_se00_protocol_artifact(
    errors: list[dict[str, str]],
    prereg: dict[str, Any],
    artifact: Any,
    *,
    path: str = "se00_protocol",
) -> None:
    artifact_errors = se00_protocol_errors(artifact, path=path)
    if artifact_errors:
        errors.extend(artifact_errors)
        if isinstance(artifact, dict) and set(artifact) == set(SE00_PROTOCOL_KEYS):
            try:
                digest = se00_protocol_sha256(artifact)
            except (TypeError, ValueError):
                return
            if digest != prereg.get("evolve_protocol_sha256"):
                _issue(
                    errors,
                    "se00_protocol_binding_mismatch",
                    "evolve_protocol_sha256",
                    f"artifact canonical hash is {digest}",
                )
        return
    digest = artifact["protocol_sha256"]
    if digest != prereg.get("evolve_protocol_sha256"):
        _issue(
            errors,
            "se00_protocol_binding_mismatch",
            "evolve_protocol_sha256",
            f"artifact canonical hash is {digest}",
        )


def _validate_se00_protocol_chain_artifact(
    errors: list[dict[str, str]],
    prereg: dict[str, Any],
    chain: Any,
    *,
    path: str = "se00_protocol_chain",
) -> None:
    chain_errors = se00_protocol_chain_errors(chain, path=path)
    if chain_errors:
        errors.extend(chain_errors)
        return
    last_hash = chain[-1]["protocol_sha256"]
    if last_hash != prereg.get("evolve_protocol_sha256"):
        _issue(
            errors,
            "se00_protocol_binding_mismatch",
            "evolve_protocol_sha256",
            f"protocol chain last hash is {last_hash}",
        )


def _validate_se00_corpus_artifact(
    errors: list[dict[str, str]],
    prereg: dict[str, Any],
    artifact: Any,
    *,
    path: str = "se00_corpus_manifest",
) -> None:
    artifact_errors = se00_corpus_manifest_errors(artifact, path=path)
    if artifact_errors:
        errors.extend(artifact_errors)
        if isinstance(artifact, dict) and set(artifact) == set(SE00_MANIFEST_KEYS):
            try:
                digest = se00_corpus_manifest_sha256(artifact)
            except (TypeError, ValueError):
                return
            if digest != prereg.get("corpus_manifest_sha256"):
                _issue(
                    errors,
                    "se00_corpus_manifest_binding_mismatch",
                    "corpus_manifest_sha256",
                    f"artifact canonical manifest hash is {digest}",
                )
        return
    digest = se00_corpus_manifest_sha256(artifact)
    if digest != prereg.get("corpus_manifest_sha256"):
        _issue(
            errors,
            "se00_corpus_manifest_binding_mismatch",
            "corpus_manifest_sha256",
            f"artifact canonical manifest hash is {digest}",
        )
    if artifact["protocol_sha256"] != prereg.get("evolve_protocol_sha256"):
        _issue(
            errors,
            "se00_manifest_protocol_mismatch",
            f"{path}.protocol_sha256",
            "manifest protocol_sha256 differs from prereg evolve_protocol_sha256",
        )
    try:
        projection = project_se00_corpus(artifact)
    except (TypeError, ValueError) as exc:
        _issue(errors, "se00_corpus_projection_invalid", path, str(exc))
        return
    expected_cases: dict[str, dict[str, Any]] = {}
    raw_cases = prereg.get("cases")
    if isinstance(raw_cases, list):
        for item in raw_cases:
            if isinstance(item, dict) and isinstance(item.get("case_id"), str):
                expected_cases[item["case_id"]] = {key: item.get(key) for key in CASE_FIELDS}
    actual_cases = {item["case_id"]: item for item in projection["cases"]}
    if actual_cases != expected_cases:
        _issue(
            errors,
            "se00_corpus_projection_mismatch",
            f"{path}.cases",
            "SE-00 corpus projection cases differ from prereg cases",
        )
    expected_split: dict[str, list[str]] = {}
    raw_split = prereg.get("split")
    for split in SPLITS:
        values = raw_split.get(split, []) if isinstance(raw_split, dict) else []
        expected_split[split] = (
            sorted(values)
            if isinstance(values, list) and all(isinstance(item, str) for item in values)
            else []
        )
    actual_split = {split: sorted(projection["split"][split]) for split in SPLITS}
    if actual_split != expected_split:
        _issue(
            errors,
            "se00_corpus_projection_mismatch",
            f"{path}.splits",
            "SE-00 corpus projection split differs from prereg split",
        )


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


def validate_prereg(
    prereg: Any,
    *,
    allow_legacy: bool = False,
    se00_protocol: Any = None,
    se00_corpus_manifest: Any = None,
    se00_protocol_chain: Any = None,
    se00_unlock_events: Any = None,
    se00_unlock_now: Any = None,
    se00_unlock_state: Any = None,
) -> list[dict[str, str]]:
    """Validate a V2 four-arm preregistration; return all fail-closed issues.

    v2 requires evolve_protocol_sha256 and corpus_manifest_sha256. Legacy v1
    unbound artifacts are rejected with legacy_schema_unbound unless
    allow_legacy=True. Optional SE-00 artifacts are validated against the full
    canonical EvolutionExperimentProtocolV2 / EvolutionCorpusManifestV2 rules
    (same error codes as #485 where feasible; plain local JSON logic, no #485
    import), then cross-checked against the bound canonical hashes and the
    projected SE-00 cases/splits. An optional protocol chain and canonical
    sealed unlock event list are validated with the same canonical rules;
    non-empty SE-00 unlock event lists additionally require explicit
    se00_unlock_now and a caller-owned one-time consumption state
    (se00_unlock_state: Se00UnlockConsumptionState/UnlockConsumptionState,
    full V1 state mapping, or used-markers mapping), mirroring #485 V2.
    """
    errors: list[dict[str, str]] = []
    if not isinstance(prereg, dict):
        _issue(errors, "invalid_type", "$", "preregistration must be an object")
        return errors
    schema = prereg.get("schema")
    legacy = schema == LEGACY_SCHEMA_PREREG
    fields = PREREG_FIELDS_LEGACY if legacy else PREREG_FIELDS
    _check_object(errors, prereg, "$", required=fields, allowed=fields)
    if schema == SCHEMA_PREREG:
        _check_binding_format(errors, prereg)
    elif schema == LEGACY_SCHEMA_PREREG:
        if not allow_legacy:
            _issue(
                errors,
                "legacy_schema_unbound",
                "schema",
                "legacy v1 has no SE-00 SHA binding; migrate to v2 with "
                "evolve_protocol_sha256 and corpus_manifest_sha256 or pass "
                "allow_legacy=True / --allow-legacy-unbound explicitly",
            )
        elif (
            se00_protocol is not None
            or se00_corpus_manifest is not None
            or se00_protocol_chain is not None
            or se00_unlock_events is not None
            or se00_unlock_now is not None
            or se00_unlock_state is not None
        ):
            _issue(
                errors,
                "legacy_binding_not_applicable",
                "schema",
                "legacy v1 cannot consume SE-00 protocol/corpus binding artifacts",
            )
    else:
        _issue(
            errors,
            "unsupported_schema",
            "schema",
            f"expected {SCHEMA_PREREG} or explicit legacy {LEGACY_SCHEMA_PREREG}",
        )
        _check_binding_format(errors, prereg)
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
    if schema == SCHEMA_PREREG:
        if se00_protocol is not None:
            _validate_se00_protocol_artifact(errors, prereg, se00_protocol)
        if se00_protocol_chain is not None:
            _validate_se00_protocol_chain_artifact(errors, prereg, se00_protocol_chain)
        if se00_corpus_manifest is not None:
            _validate_se00_corpus_artifact(errors, prereg, se00_corpus_manifest)
        if se00_unlock_events is not None:
            if se00_corpus_manifest is None:
                _issue(
                    errors,
                    "invalid_unlock_event",
                    "se00_unlock_events",
                    "se00_unlock_events requires se00_corpus_manifest",
                )
            elif not se00_corpus_manifest_errors(se00_corpus_manifest, path="se00_corpus_manifest"):
                errors.extend(
                    se00_unlock_events_errors(
                        se00_corpus_manifest,
                        se00_unlock_events,
                        path="se00_unlock_events",
                        now=se00_unlock_now,
                        state=se00_unlock_state,
                    )
                )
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
    legacy = prereg.get("schema") == LEGACY_SCHEMA_PREREG
    run_fields = RUN_FIELDS_LEGACY if legacy else RUN_FIELDS
    expected_run_schema = LEGACY_SCHEMA_RUN if legacy else SCHEMA_RUN
    _check_object(errors, run, "$", required=run_fields, allowed=run_fields)
    if prereg.get("status") != "FROZEN":
        _issue(
            errors,
            "prereg_not_frozen",
            "prereg.status",
            "arm runs require a FROZEN preregistration",
        )
    if run.get("schema") != expected_run_schema:
        _issue(errors, "unsupported_schema", "schema", f"expected {expected_run_schema}")
    if run.get("experiment_id") != prereg.get("experiment_id"):
        _issue(errors, "experiment_id_mismatch", "experiment_id")
    if run.get("prereg_sha256") != prereg_sha256(prereg):
        _issue(errors, "prereg_sha_mismatch", "prereg_sha256")
    if not legacy:
        _check_binding_format(errors, run)
        _check_binding_matches_prereg(errors, run, prereg)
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


def validate_run(prereg: Any, run: Any, *, allow_legacy: bool = False) -> list[dict[str, str]]:
    """Validate one arm run record against a valid V2 preregistration."""
    prereg_errors = validate_prereg(prereg, allow_legacy=allow_legacy)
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
    allow_legacy: bool = False,
) -> list[dict[str, str]]:
    """Validate a V2 aggregated report against a valid preregistration and raw runs.

    Raw arm-run documents (runs=... or raw_runs=... / --runs/--run) are
    REQUIRED: every report source_runs entry is verified for arm/split/seed/
    repetition key, run_id and canonical SHA-256 against the actual raw run
    documents, and missing/orphan/duplicate/forged entries are rejected. A
    structural-only validate_report call without raw runs fails closed with
    raw_runs_required; it is not accepted as provenance evidence.
    """
    prereg_errors = validate_prereg(prereg, allow_legacy=allow_legacy)
    if prereg_errors:
        return prereg_errors
    assert isinstance(prereg, dict)
    legacy = prereg.get("schema") == LEGACY_SCHEMA_PREREG
    report_fields = REPORT_FIELDS_LEGACY if legacy else REPORT_FIELDS
    expected_report_schema = LEGACY_SCHEMA_REPORT if legacy else SCHEMA_REPORT
    errors: list[dict[str, str]] = []
    if not isinstance(report, dict):
        _issue(errors, "invalid_type", "$", "report must be an object")
        return errors
    _check_object(errors, report, "$", required=report_fields, allowed=report_fields)
    if report.get("schema") != expected_report_schema:
        _issue(errors, "unsupported_schema", "schema", f"expected {expected_report_schema}")
    if report.get("experiment_id") != prereg["experiment_id"]:
        _issue(errors, "experiment_id_mismatch", "experiment_id")
    if report.get("prereg_sha256") != prereg_sha256(prereg):
        _issue(errors, "prereg_sha_mismatch", "prereg_sha256")
    if not legacy:
        _check_binding_format(errors, report)
        _check_binding_matches_prereg(errors, report, prereg)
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


def build_report(
    prereg: Any,
    runs: Any,
    *,
    allow_legacy: bool = False,
    se00_protocol: Any = None,
    se00_corpus_manifest: Any = None,
    se00_protocol_chain: Any = None,
    se00_unlock_events: Any = None,
    se00_unlock_now: Any = None,
    se00_unlock_state: Any = None,
) -> dict[str, Any]:
    """Validate all 12 arm/split runs and build the deterministic V2 report."""
    issues = validate_prereg(
        prereg,
        allow_legacy=allow_legacy,
        se00_protocol=se00_protocol,
        se00_corpus_manifest=se00_corpus_manifest,
        se00_protocol_chain=se00_protocol_chain,
        se00_unlock_events=se00_unlock_events,
        se00_unlock_now=se00_unlock_now,
        se00_unlock_state=se00_unlock_state,
    )
    if not issues and isinstance(prereg, dict) and prereg.get("status") != "FROZEN":
        issues = [_issue_dict("prereg_not_frozen", "status", "report requires FROZEN prereg")]
    if issues:
        raise ExperimentValidationError(issues)
    assert isinstance(prereg, dict)
    legacy = prereg.get("schema") == LEGACY_SCHEMA_PREREG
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
    report: dict[str, Any] = {
        "schema": LEGACY_SCHEMA_REPORT if legacy else SCHEMA_REPORT,
        "experiment_id": prereg["experiment_id"],
        "prereg_sha256": prereg_sha256(prereg),
    }
    if not legacy:
        report["evolve_protocol_sha256"] = prereg["evolve_protocol_sha256"]
        report["corpus_manifest_sha256"] = prereg["corpus_manifest_sha256"]
    report.update(
        {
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
    )
    report_errors = validate_report(report, prereg, runs=validated, allow_legacy=allow_legacy)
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


def _load_se00_unlock_state_file(path: str | None) -> Any:
    """Load caller-owned SE-00 unlock consumption state for CLI validation.

    Missing file starts a fresh empty state; an existing file must be a valid
    EvolutionCorpusUnlockConsumptionV1 mapping (or simplified used-markers
    mapping). Invalid content is returned as a mapping that the validator
    reports as invalid_unlock_state (no state is consumed or written on
    validation failure).
    """
    if not path:
        return None
    state_path = Path(path)
    if not state_path.exists():
        return Se00UnlockConsumptionState()
    document = _load_json(state_path)
    try:
        return _se00_state_from_mapping(document)
    except ValueError as exc:
        return {"_invalid_state_error": str(exc)}


def _save_se00_unlock_state_file(path: str | None, state: Any) -> None:
    """Persist consumed SE-00 unlock state after a fully successful command."""
    if not path or not isinstance(state, Se00UnlockConsumptionState):
        return
    state_path = Path(path)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = state_path.with_name(state_path.name + ".tmp")
    temporary.write_text(
        json.dumps(state.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(state_path)


def _binding_artifacts(
    args: argparse.Namespace,
) -> tuple[Any, Any, Any, Any, Any, Any, str | None]:
    protocol = (
        _load_json(Path(args.se00_protocol)) if getattr(args, "se00_protocol", None) else None
    )
    manifest = (
        _load_json(Path(args.se00_corpus_manifest))
        if getattr(args, "se00_corpus_manifest", None)
        else None
    )
    chain = (
        _load_json(Path(args.se00_protocol_chain))
        if getattr(args, "se00_protocol_chain", None)
        else None
    )
    unlock_events: list[Any] | None = None
    unlock_now = getattr(args, "se00_unlock_now", None)
    unlock_state: Any = None
    unlock_state_path: str | None = None
    raw_events = getattr(args, "se00_unlock_event", None)
    if raw_events:
        unlock_events = []
        for item in raw_events:
            loaded = _load_json(Path(item))
            if isinstance(loaded, list):
                unlock_events.extend(loaded)
            else:
                unlock_events.append(loaded)
        unlock_state_path = getattr(args, "se00_unlock_state", None)
        unlock_state = _load_se00_unlock_state_file(unlock_state_path)
    return protocol, manifest, chain, unlock_events, unlock_now, unlock_state, unlock_state_path


def _add_binding_options(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--se00-protocol",
        help=(
            "optional canonical EvolutionExperimentProtocolV2 JSON; full #485-equivalent "
            "validation plus SHA-256 cross-check"
        ),
    )
    command.add_argument(
        "--se00-corpus-manifest",
        help=(
            "optional canonical EvolutionCorpusManifestV2 JSON; full #485-equivalent "
            "validation plus SHA-256/projection cross-check"
        ),
    )
    command.add_argument(
        "--se00-protocol-chain",
        help=(
            "optional JSON list of sealed EvolutionExperimentProtocolV2 artifacts "
            "(append-only chain)"
        ),
    )
    command.add_argument(
        "--se00-unlock-event",
        action="append",
        help=(
            "optional canonical EvolutionCorpusUnlockEventV2 (V2 bound) sealed_final_test "
            "unlock event JSON (repeatable; requires --se00-corpus-manifest, "
            "--se00-unlock-now and --se00-unlock-state; legacy 8-key events rejected)"
        ),
    )
    command.add_argument(
        "--se00-unlock-now",
        help=(
            "explicit timezone-aware ISO-8601 now timestamp required with "
            "--se00-unlock-event for V2 unlock window/custody checks"
        ),
    )
    command.add_argument(
        "--se00-unlock-state",
        help=(
            "caller-owned SE-00 unlock consumption state JSON path for one-time V2 "
            "unlock validation; loaded if present (fresh empty state if absent) and "
            "written on successful command when --se00-unlock-event is supplied"
        ),
    )
    command.add_argument(
        "--allow-legacy-unbound",
        action="store_true",
        help="explicitly allow legacy evolve-v2-*-v1 unbound artifacts (no SE-00 SHA binding)",
    )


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
    (
        protocol,
        manifest,
        chain,
        unlock_events,
        unlock_now,
        unlock_state,
        unlock_state_path,
    ) = _binding_artifacts(args)
    allow_legacy = bool(args.allow_legacy_unbound)
    errors = validate_prereg(
        prereg,
        allow_legacy=allow_legacy,
        se00_protocol=protocol,
        se00_corpus_manifest=manifest,
        se00_protocol_chain=chain,
        se00_unlock_events=unlock_events,
        se00_unlock_now=unlock_now,
        se00_unlock_state=unlock_state,
    )
    if errors:
        return _emit_errors(errors)
    _save_se00_unlock_state_file(unlock_state_path, unlock_state)
    assert isinstance(prereg, dict)
    summary: dict[str, Any] = {
        "ok": True,
        "schema": prereg["schema"],
        "status": prereg["status"],
        "experiment_id": prereg["experiment_id"],
        "prereg_sha256": prereg_sha256(prereg),
        "case_sha": prereg["fixed"]["case_sha"],
        "sealed_cases": len(prereg["split"][SEALED_SPLIT]),
        "sealed_unlock_events": len(prereg["sealed_unlock_events"]),
        "families": sorted({item["family"] for item in prereg["cases"]}),
        "defect_classes": sorted({item["defect_class"] for item in prereg["cases"]}),
    }
    if prereg["schema"] == SCHEMA_PREREG:
        summary["evolve_protocol_sha256"] = prereg["evolve_protocol_sha256"]
        summary["corpus_manifest_sha256"] = prereg["corpus_manifest_sha256"]
    _print_json(summary)
    return 0


def _cmd_validate_run(args: argparse.Namespace) -> int:
    prereg = _load_json(Path(args.prereg))
    (
        protocol,
        manifest,
        chain,
        unlock_events,
        unlock_now,
        unlock_state,
        unlock_state_path,
    ) = _binding_artifacts(args)
    allow_legacy = bool(args.allow_legacy_unbound)
    prereg_errors = validate_prereg(
        prereg,
        allow_legacy=allow_legacy,
        se00_protocol=protocol,
        se00_corpus_manifest=manifest,
        se00_protocol_chain=chain,
        se00_unlock_events=unlock_events,
        se00_unlock_now=unlock_now,
        se00_unlock_state=unlock_state,
    )
    if prereg_errors:
        return _emit_errors(prereg_errors)
    run = _load_json(Path(args.run))
    errors = validate_run(prereg, run, allow_legacy=allow_legacy)
    if errors:
        return _emit_errors(errors)
    _save_se00_unlock_state_file(unlock_state_path, unlock_state)
    assert isinstance(run, dict)
    _print_json(
        {
            "ok": True,
            "schema": run["schema"],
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
    (
        protocol,
        manifest,
        chain,
        unlock_events,
        unlock_now,
        unlock_state,
        unlock_state_path,
    ) = _binding_artifacts(args)
    allow_legacy = bool(args.allow_legacy_unbound)
    paths = _run_paths(args)
    if not paths:
        sys.stderr.write("no run records supplied; use --runs DIR or --run FILE\n")
        return 2
    runs = [_load_json(path) for path in paths]
    try:
        report = build_report(
            prereg,
            runs,
            allow_legacy=allow_legacy,
            se00_protocol=protocol,
            se00_corpus_manifest=manifest,
            se00_protocol_chain=chain,
            se00_unlock_events=unlock_events,
            se00_unlock_now=unlock_now,
            se00_unlock_state=unlock_state,
        )
    except ExperimentValidationError as exc:
        return _emit_errors(exc.errors)
    _save_se00_unlock_state_file(unlock_state_path, unlock_state)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8"
    )
    summary: dict[str, Any] = {
        "ok": True,
        "schema": report["schema"],
        "out": str(out),
        "report_sha256": _sha256_json(report),
        "source_runs": len(report["source_runs"]),
        "sealed_target": report["denominator"]["sealed_target"],
    }
    if report["schema"] == SCHEMA_REPORT:
        summary["evolve_protocol_sha256"] = report["evolve_protocol_sha256"]
        summary["corpus_manifest_sha256"] = report["corpus_manifest_sha256"]
    _print_json(summary)
    return 0


def _cmd_validate_report(args: argparse.Namespace) -> int:
    prereg = _load_json(Path(args.prereg))
    (
        protocol,
        manifest,
        chain,
        unlock_events,
        unlock_now,
        unlock_state,
        unlock_state_path,
    ) = _binding_artifacts(args)
    allow_legacy = bool(args.allow_legacy_unbound)
    prereg_errors = validate_prereg(
        prereg,
        allow_legacy=allow_legacy,
        se00_protocol=protocol,
        se00_corpus_manifest=manifest,
        se00_protocol_chain=chain,
        se00_unlock_events=unlock_events,
        se00_unlock_now=unlock_now,
        se00_unlock_state=unlock_state,
    )
    if prereg_errors:
        return _emit_errors(prereg_errors)
    report = _load_json(Path(args.report))
    paths = _run_paths(args)
    if not paths:
        sys.stderr.write("no raw run records supplied; use --runs DIR or --run FILE\n")
        return 2
    runs = [_load_json(path) for path in paths]
    errors = validate_report(report, prereg, runs=runs, allow_legacy=allow_legacy)
    if errors:
        return _emit_errors(errors)
    _save_se00_unlock_state_file(unlock_state_path, unlock_state)
    assert isinstance(report, dict)
    _print_json(
        {
            "ok": True,
            "schema": report["schema"],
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
    _add_binding_options(prereg_cmd)
    prereg_cmd.set_defaults(func=_cmd_validate_prereg)
    run_cmd = sub.add_parser("validate-run", help="validate one arm run record")
    run_cmd.add_argument("--prereg", required=True)
    run_cmd.add_argument("--run", required=True)
    _add_binding_options(run_cmd)
    run_cmd.set_defaults(func=_cmd_validate_run)
    report_cmd = sub.add_parser(
        "report",
        help="build a deterministic report from all arm/split/seed/repetition runs",
    )
    report_cmd.add_argument("--prereg", required=True)
    report_cmd.add_argument("--runs", help="directory of *.json run records")
    report_cmd.add_argument("--run", action="append", help="explicit run record (repeatable)")
    report_cmd.add_argument("--out", required=True)
    _add_binding_options(report_cmd)
    report_cmd.set_defaults(func=_cmd_report)
    validate_cmd = sub.add_parser(
        "validate-report",
        help="validate an aggregated report against raw run documents",
    )
    validate_cmd.add_argument("--prereg", required=True)
    validate_cmd.add_argument("--report", required=True)
    _add_binding_options(validate_cmd)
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
