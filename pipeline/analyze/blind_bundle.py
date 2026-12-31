"""P1-6 frozen blind-localisation candidate bundle and post-freeze scoring.

Builds a hash-bound candidate table from an already enumerated SiteCandidateUniverseV1
with hidden truth rejected from the candidate universe, freezes it before any model
run, and scores a supplied ranked site list against hidden truth only after the
bundle is frozen. It never calls a model, executes an ELF, repairs a binary or
claims a verified repair; scoring is a declared-output evaluation only.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

UNIVERSE_SCHEMA = "SiteCandidateUniverseV1"
BUNDLE_SCHEMA = "BlindLocalisationBundleV1"
SCORE_SCHEMA = "BlindLocalisationScoreV1"
BUNDLE_ID = "s2-blind-localisation-bundle@1"
SITE_KINDS = ("branch", "call", "format", "memory_access")
TRUTH_KEYS = frozenset(
    {
        "truth",
        "hidden_truth",
        "is_defect",
        "defect_site",
        "label",
        "expected",
        "answer",
        "ground_truth",
    }
)
_HEX_ADDR = re.compile(r"^0x[0-9a-f]+$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_BUNDLE_KEYS = {"schema_version", "case_id", "universe_source", "candidate_table", "bundle_sha256"}


class BlindBundleError(ValueError):
    """Blind-localisation bundle refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _bundle_hash(payload: dict[str, Any]) -> str:
    body = dict(payload)
    body.pop("bundle_sha256", None)
    return _sha256((BUNDLE_SCHEMA + "\n").encode("utf-8") + _canonical(body).encode("utf-8"))


def _vaddr(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _HEX_ADDR.match(value) or int(value, 16) <= 0:
        raise BlindBundleError(code, f"{field} must be positive 0x-prefixed lowercase hex")
    return value


def _forbidden_key_scan(value: Any, path: str) -> None:
    if isinstance(value, dict):
        bad = sorted(set(value) & TRUTH_KEYS)
        if bad:
            raise BlindBundleError("hidden_truth_in_candidates", f"{path}: {bad}")
        for key, item in value.items():
            _forbidden_key_scan(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _forbidden_key_scan(item, f"{path}[{index}]")


def build_blind_bundle(case_id: str, universe: Any, *, max_candidates: int = 512) -> dict[str, Any]:
    """Freeze a truth-free candidate table from a SiteCandidateUniverseV1 record."""

    if not isinstance(case_id, str) or not _SLUG.match(case_id):
        raise BlindBundleError("invalid_bundle", "case_id invalid")
    if (
        not isinstance(max_candidates, int)
        or isinstance(max_candidates, bool)
        or max_candidates <= 0
    ):
        raise BlindBundleError("invalid_bundle", "max_candidates must be positive")
    if not isinstance(universe, dict) or universe.get("schema_version") != UNIVERSE_SCHEMA:
        raise BlindBundleError("invalid_universe", "universe schema_version mismatch")
    _forbidden_key_scan(universe, "universe")
    source = universe.get("source")
    if (
        not isinstance(source, dict)
        or not isinstance(source.get("sha256"), str)
        or not _HEX64.match(source["sha256"])
        or not isinstance(source.get("byte_length"), int)
        or isinstance(source.get("byte_length"), bool)
        or source["byte_length"] <= 0
    ):
        raise BlindBundleError("invalid_universe", "source hash/length invalid")
    policy = universe.get("policy")
    if not isinstance(policy, dict):
        raise BlindBundleError("invalid_universe", "policy missing")
    if policy.get("hidden_truth_used") is not False:
        raise BlindBundleError("hidden_truth_used", "universe policy used hidden truth")
    if policy.get("no_all_executable_fallback") is not True:
        raise BlindBundleError("invalid_universe", "no_all_executable_fallback must be true")
    if policy.get("truncation_allowed") is not False:
        raise BlindBundleError("invalid_universe", "truncation_allowed must be false")
    claims = universe.get("claims")
    if isinstance(claims, dict) and claims.get("hidden_truth_used") is not False:
        raise BlindBundleError("hidden_truth_used", "universe claims used hidden truth")
    candidates = universe.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise BlindBundleError("invalid_universe", "candidates must be non-empty")
    table: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for index, candidate in enumerate(candidates):
        if not isinstance(candidate, dict):
            raise BlindBundleError("invalid_candidate", f"candidate #{index} must be an object")
        bad = sorted(set(candidate) & TRUTH_KEYS)
        if bad:
            raise BlindBundleError("hidden_truth_in_candidates", f"candidate #{index}: {bad}")
        site = _vaddr(candidate.get("site_vaddr"), "site_vaddr", "invalid_candidate")
        kind = candidate.get("site_kind")
        if kind not in SITE_KINDS:
            raise BlindBundleError("invalid_candidate", f"candidate #{index}: site_kind invalid")
        raw = candidate.get("instruction_bytes")
        if (
            not isinstance(raw, str)
            or not raw
            or len(raw) % 2
            or any(ch not in "0123456789abcdef" for ch in raw)
        ):
            raise BlindBundleError("invalid_candidate", f"candidate #{index}: instruction_bytes")
        key = (site, kind)
        if key in seen:
            raise BlindBundleError("duplicate_candidate", f"{site}:{kind}")
        seen.add(key)
        table.append({"site_vaddr": site, "site_kind": kind, "instruction_bytes": raw})
    if len(table) > max_candidates:
        raise BlindBundleError(
            "candidate_limit_exceeded",
            f"{len(table)} candidates exceed max_candidates {max_candidates}",
        )
    table.sort(
        key=lambda row: (int(row["site_vaddr"], 16), row["site_kind"], row["instruction_bytes"])
    )
    payload = {
        "schema_version": BUNDLE_SCHEMA,
        "case_id": case_id,
        "universe_source": {"sha256": source["sha256"], "byte_length": source["byte_length"]},
        "candidate_table": table,
    }
    payload["bundle_sha256"] = _bundle_hash(payload)
    return payload


def validate_blind_bundle(bundle: Any) -> dict[str, Any]:
    if not isinstance(bundle, dict) or set(bundle) != _BUNDLE_KEYS:
        raise BlindBundleError("invalid_bundle", "bundle keys mismatch")
    if bundle.get("schema_version") != BUNDLE_SCHEMA:
        raise BlindBundleError("invalid_bundle", "schema_version mismatch")
    if not isinstance(bundle.get("case_id"), str) or not _SLUG.match(bundle["case_id"]):
        raise BlindBundleError("invalid_bundle", "case_id invalid")
    source = bundle.get("universe_source")
    if (
        not isinstance(source, dict)
        or set(source) != {"sha256", "byte_length"}
        or not isinstance(source.get("sha256"), str)
        or not _HEX64.match(source["sha256"])
        or not isinstance(source.get("byte_length"), int)
        or isinstance(source.get("byte_length"), bool)
        or source["byte_length"] <= 0
    ):
        raise BlindBundleError("invalid_bundle", "universe_source invalid")
    if bundle.get("bundle_sha256") != _bundle_hash(bundle):
        raise BlindBundleError("bundle_hash_mismatch", "bundle_sha256 mismatch")
    table = bundle.get("candidate_table")
    if not isinstance(table, list) or not table:
        raise BlindBundleError("invalid_bundle", "candidate_table must be non-empty")
    seen: set[tuple[str, str]] = set()
    for row in table:
        if not isinstance(row, dict) or set(row) != {
            "site_vaddr",
            "site_kind",
            "instruction_bytes",
        }:
            raise BlindBundleError("invalid_bundle", "candidate row shape mismatch")
        site = _vaddr(row.get("site_vaddr"), "site_vaddr", "invalid_bundle")
        if row.get("site_kind") not in SITE_KINDS:
            raise BlindBundleError("invalid_bundle", "site_kind invalid")
        raw = row.get("instruction_bytes")
        if (
            not isinstance(raw, str)
            or not raw
            or len(raw) % 2
            or any(ch not in "0123456789abcdef" for ch in raw)
        ):
            raise BlindBundleError("invalid_bundle", "instruction_bytes invalid")
        key = (site, row["site_kind"])
        if key in seen:
            raise BlindBundleError("duplicate_candidate", f"{site}:{row['site_kind']}")
        seen.add(key)
    return {
        "schema_version": "BlindLocalisationBundleRecordV1",
        "backend_id": BUNDLE_ID,
        "case_id": bundle["case_id"],
        "bundle_sha256": bundle["bundle_sha256"],
        "candidate_count": len(table),
        "universe_source": dict(source),
        "checks": {
            "bundle_hash_matches": True,
            "candidate_table_unique_and_valid": True,
            "no_hidden_truth_fields": True,
            "candidate_table_frozen": True,
        },
        "claims": {
            "model_called": False,
            "hidden_truth_used": False,
            "localisation_claimed": False,
            "repair_verified": False,
        },
        "limitations": [
            "Bundle validation only: no model call, prompt run, ELF execution or repair "
            "verification.",
            "Candidate table and universe source hash are declared inputs; they are not "
            "re-derived from ELF bytes here.",
            "Freezing prevents later truth injection into the prompt table but does not prove "
            "model behaviour or hidden-truth isolation in external tooling.",
        ],
    }


def score_blind_localisation(
    bundle: dict[str, Any], output: Any, hidden_truth: Any
) -> dict[str, Any]:
    """Score a supplied ranked candidate list after the bundle is frozen."""

    validate_blind_bundle(bundle)
    sites = {row["site_vaddr"] for row in bundle["candidate_table"]}
    if not isinstance(output, dict) or set(output) != {"ranked_sites"}:
        raise BlindBundleError("invalid_output", "output must contain ranked_sites")
    ranked = output.get("ranked_sites")
    if not isinstance(ranked, list) or not all(isinstance(s, str) for s in ranked):
        raise BlindBundleError("invalid_output", "ranked_sites must be a list of addresses")
    seen: set[str] = set()
    clean_ranked: list[str] = []
    for site in ranked:
        _vaddr(site, "ranked_sites", "invalid_output")
        if site in seen:
            raise BlindBundleError("duplicate_output_site", site)
        if site not in sites:
            raise BlindBundleError("unknown_output_site", site)
        seen.add(site)
        clean_ranked.append(site)
    if not isinstance(hidden_truth, dict) or set(hidden_truth) != {"site_vaddr"}:
        raise BlindBundleError("invalid_hidden_truth", "hidden_truth must contain site_vaddr")
    truth = _vaddr(
        hidden_truth.get("site_vaddr"), "hidden_truth.site_vaddr", "invalid_hidden_truth"
    )
    rank = clean_ranked.index(truth) + 1 if truth in clean_ranked else None
    return {
        "schema_version": SCORE_SCHEMA,
        "backend_id": BUNDLE_ID,
        "case_id": bundle["case_id"],
        "bundle_sha256": bundle["bundle_sha256"],
        "candidate_count": len(sites),
        "ranked_count": len(clean_ranked),
        "hidden_truth_site_vaddr": truth,
        "truth_in_candidates": truth in sites,
        "truth_rank": rank,
        "top1": rank == 1,
        "top3": rank is not None and rank <= 3,
        "localised": rank is not None,
        "output_sha256": _sha256(_canonical(output).encode("utf-8")),
        "checks": {
            "bundle_frozen_and_valid": True,
            "output_sites_unique_and_in_candidate_table": True,
            "hidden_truth_used_only_for_post_freeze_scoring": True,
        },
        "claims": {
            "model_called": False,
            "truth_used_in_prompt": False,
            "truth_used_for_scoring": True,
            "localisation_result_computed": True,
            "repair_verified": False,
            "general_capability_claimed": False,
        },
        "limitations": [
            "Scores only a caller-supplied ranked list against declared hidden truth; no model "
            "is called, no output is generated and no repair candidate is built or verified.",
            "Scoring is post-freeze; this record does not prove how the ranked list was produced "
            "or that hidden truth was excluded from prompts, memory, tuning or external tooling.",
            "Top-1/top-3/localised are limited to the supplied candidate table; truth outside "
            "the table can never be localised and must not be reported as a model failure "
            "without that context.",
        ],
    }
