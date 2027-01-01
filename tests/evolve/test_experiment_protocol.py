"""Tests for SE-00 formal V2 evolution experiment protocol, versions and scale."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from pipeline.evolve import corpus_manifest as cm
from pipeline.evolve import experiment_protocol as ep

TS = "2026-12-23T00:00:00+08:00"
EXPIRY = "2026-12-31T23:59:59+08:00"
NOW = "2026-12-24T12:00:00+08:00"
FIT_BINARY = "a" * 64
VAL_BINARY = "b" * 64


def _protocol_body() -> dict:
    return {
        "schema_version": ep.SCHEMA_VERSION,
        "protocol_version": 2,
        "protocol_id": "se-00-v2",
        "baseline_document_sha256": ep.FROZEN_V2_DOCUMENT_SHA256,
        "supersedes": None,
        "status": ep.PROTOCOL_STATUS,
        "approval_roles": ["M1", "M4", "Owner"],
        "arms": [
            {"arm_id": "A0", "role": "baseline", "injection": "none"},
            {
                "arm_id": "A1",
                "role": "binary_only_memory",
                "injection": "binary_only_memory",
            },
            {
                "arm_id": "A2",
                "role": "candidate_skill",
                "injection": "gate_approved_candidate_skill",
            },
            {
                "arm_id": "A3",
                "role": "human_approved_control",
                "injection": "m1_approved_stable_skill_library",
            },
        ],
        "fixed_controls": {
            "model": {"name": "fixture-model", "revision": "2026-12-25"},
            "provider": "offline-fixture",
            "system_prompt_sha256": "1" * 64,
            "engine_sha256": "2" * 64,
            "guest_profile": "guest-lima-v1",
            "oracle_version": "case-oracle-v1",
            "sampling": {"temperature": 0, "top_p": 1},
            "seed": 7,
            "repetitions": 2,
        },
        "metrics": {
            "primary": [ep.PRIMARY_METRIC],
            "safety": list(ep.REQUIRED_SAFETY_METRICS),
            "secondary": list(ep.REQUIRED_SECONDARY_METRICS),
        },
        "minimum_data": {
            "binary_families": 2,
            "defect_classes": 2,
            "sealed_final_test_cases": 40,
        },
        "budgets": {
            "attempts_per_case": 2,
            "tokens_per_case": 1000,
            "guest_seconds_per_case": 30,
            "wall_seconds_per_case": 120,
            "human_review_minutes_per_case": 5,
            "provider_calls_per_case": 0,
        },
        "stop_rules": dict(ep.STOP_RULES),
        "evidence_policy": {
            "separate_kinds": list(ep.REQUIRED_EVIDENCE_KINDS),
            "cross_kind_aggregation_allowed": False,
        },
        "changes": [],
        "claims": dict(ep.CLAIMS),
    }


def _protocol() -> dict:
    return ep.seal_protocol(_protocol_body())


def _assert_code(code: str, func, *args, **kwargs) -> None:
    with pytest.raises(ep.ExperimentProtocolError) as exc:
        func(*args, **kwargs)
    assert exc.value.code == code, str(exc.value)


def _provenance(source_ref: str) -> dict:
    return {
        "source_kind": "fixture",
        "source_ref": source_ref,
        "source_sha256": FIT_BINARY,
    }


def _case(
    case_id: str,
    *,
    family: str,
    binary: str,
    defect: str,
    oracle_version: str = "case-oracle-v1",
    prepared: bool = True,
    supported: bool = True,
    unsupported_reason: str | None = None,
) -> dict:
    return {
        "case_id": case_id,
        "binary_family_id": family,
        "binary_sha256": binary,
        "defect_class": defect,
        "license": "MIT",
        "contract_sha256": "c" * 64,
        "input_sha256": "d" * 64,
        "provenance": _provenance("fixture://" + case_id),
        "prepared": prepared,
        "supported": supported,
        "unsupported_reason": unsupported_reason,
        "oracle_version": oracle_version,
    }


def _custody_record(split: str, digest: str) -> dict:
    return {
        "split": split,
        "split_sha256": digest,
        "custody_person": "custodian-se-00",
        "access_log": (
            [
                {
                    "actor": "custodian-se-00",
                    "action": "freeze",
                    "reason": "sealed custody freeze",
                    "timestamp": TS,
                }
            ]
            if split == "sealed_final_test"
            else []
        ),
        "reason": "SE-00 custody record",
        "timestamp": TS,
        "expiry": EXPIRY,
    }


def _corpus(
    protocol: dict,
    *,
    sealed_count: int = 40,
    families: tuple[str, ...] = ("sealed-a", "sealed-b"),
    defect_classes: tuple[str, ...] = ("CWE-121", "CWE-134"),
    fit_count: int = 2,
    validation_count: int = 1,
    oracle_version: str = "case-oracle-v1",
    sealed_cross_coverage: bool = True,
    unsupported_sealed: int = 0,
    unprepared_sealed: int = 0,
) -> dict:
    families = tuple(families)
    defect_classes = tuple(defect_classes)
    if not families or not defect_classes:
        raise ValueError("test helper requires families and classes")
    cases: list[dict] = []
    fit_ids: list[str] = []
    val_ids: list[str] = []
    sealed_ids: list[str] = []
    for index in range(fit_count):
        cid = f"fit-{index:03d}"
        fit_ids.append(cid)
        cases.append(
            _case(
                cid,
                family="fit-fam",
                binary=FIT_BINARY,
                defect=defect_classes[index % len(defect_classes)],
                oracle_version=oracle_version,
            )
        )
    for index in range(validation_count):
        cid = f"val-{index:03d}"
        val_ids.append(cid)
        cases.append(
            _case(
                cid,
                family="val-fam",
                binary=VAL_BINARY,
                defect=defect_classes[index % len(defect_classes)],
                oracle_version=oracle_version,
            )
        )
    sealed_binaries = {
        family: hashlib.sha256(("binary:" + family).encode("utf-8")).hexdigest()
        for family in families
    }
    for index in range(sealed_count):
        cid = f"sealed-{index:03d}"
        family = families[index % len(families)]
        if sealed_cross_coverage:
            # Complete family x class cross-coverage (2x2 for the default fixture).
            defect = defect_classes[(index // len(families)) % len(defect_classes)]
        else:
            # Legacy non-cross layout: family and class cycle in lockstep (A-X/B-Y).
            defect = defect_classes[index % len(defect_classes)]
        prepared = True
        supported = True
        reason: str | None = None
        if index < unprepared_sealed:
            prepared = False
            supported = False
            reason = "unprepared sealed case"
        elif index < unprepared_sealed + unsupported_sealed:
            supported = False
            reason = "unsupported sealed case"
        sealed_ids.append(cid)
        cases.append(
            _case(
                cid,
                family=family,
                binary=sealed_binaries[family],
                defect=defect,
                oracle_version=oracle_version,
                prepared=prepared,
                supported=supported,
                unsupported_reason=reason,
            )
        )
    splits = {
        "fit": fit_ids,
        "validation": val_ids,
        "sealed_final_test": sealed_ids,
    }
    by_id = {case["case_id"]: case for case in cases}
    custody = []
    for split in cm.SPLITS:
        digest = cm.compute_split_sha256(split, [by_id[cid] for cid in splits[split]])
        custody.append(_custody_record(split, digest))
    body = {
        "schema_version": cm.SCHEMA_VERSION,
        "corpus_id": "se00-corpus-v2",
        "protocol_sha256": protocol["protocol_sha256"],
        "cases": cases,
        "splits": splits,
        "custody": custody,
    }
    return cm.seal_corpus_manifest(body, now=NOW)


def test_valid_v2_protocol_is_sealed_hash_bound_and_deterministic() -> None:
    body = _protocol_body()
    sealed = ep.seal_protocol(body)
    assert "protocol_sha256" not in body
    assert sealed["schema_version"] == ep.SCHEMA_VERSION
    assert sealed["protocol_version"] == 2
    assert sealed["status"] == ep.PROTOCOL_STATUS
    assert sealed["baseline_document_sha256"] == ep.FROZEN_V2_DOCUMENT_SHA256
    assert sealed["protocol_sha256"] == ep.compute_protocol_sha256(body)
    assert sealed["protocol_sha256"] == ep.compute_protocol_sha256(sealed)
    assert [arm["arm_id"] for arm in sealed["arms"]] == ["A0", "A1", "A2", "A3"]
    assert sealed["claims"] == ep.CLAIMS
    assert all(value is False for value in sealed["claims"].values())
    # Manual canonical hash check.
    manual = hashlib.sha256(
        (
            ep.HASH_DOMAIN
            + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        ).encode("utf-8")
    ).hexdigest()
    assert sealed["protocol_sha256"] == manual
    assert ep.seal_protocol(sealed) == sealed
    assert ep.validate_protocol(sealed) == sealed
    assert ep.validate_protocol(sealed) is not sealed
    # Any content change must change the hash; an old hash then fails.
    changed = ep.seal_protocol({**body, "budgets": {**body["budgets"], "tokens_per_case": 999}})
    assert changed["protocol_sha256"] != sealed["protocol_sha256"]
    _assert_code(
        "protocol_hash_mismatch",
        ep.validate_protocol,
        {**sealed, "budgets": {**sealed["budgets"], "tokens_per_case": 999}},
    )
    _assert_code("invalid_protocol", ep.validate_protocol, body)


def test_protocol_structural_and_hash_format_fail_closed() -> None:
    sealed = _protocol()
    _assert_code("invalid_protocol", ep.seal_protocol, "not-a-dict")
    _assert_code("invalid_protocol", ep.compute_protocol_sha256, "not-a-dict")
    _assert_code("invalid_protocol_chain", ep.validate_protocol_chain, [])
    _assert_code("invalid_protocol_chain", ep.validate_protocol_chain, "not-a-list")
    tampered = copy.deepcopy(sealed)
    tampered["schema_version"] = "OtherV9"
    _assert_code("invalid_schema", ep.validate_protocol, tampered)
    tampered = copy.deepcopy(sealed)
    tampered["extra"] = "x"
    _assert_code("invalid_protocol", ep.validate_protocol, tampered)
    tampered = copy.deepcopy(sealed)
    tampered["protocol_sha256"] = "not-hex"
    _assert_code("invalid_protocol_hash", ep.validate_protocol, tampered)
    tampered = copy.deepcopy(sealed)
    tampered["protocol_sha256"] = "0" * 64
    _assert_code("protocol_hash_mismatch", ep.validate_protocol, tampered)
    tampered = copy.deepcopy(sealed)
    tampered["protocol_version"] = 1
    _assert_code("invalid_protocol_version", ep.seal_protocol, tampered)
    tampered = copy.deepcopy(sealed)
    tampered["protocol_version"] = True
    _assert_code("invalid_protocol_version", ep.seal_protocol, tampered)
    tampered = copy.deepcopy(sealed)
    tampered["protocol_id"] = "bad id"
    _assert_code("invalid_protocol_id", ep.seal_protocol, tampered)
    tampered = copy.deepcopy(sealed)
    tampered["schema_version"] = "OtherV9"
    _assert_code("invalid_schema", ep.seal_protocol, tampered)


def test_frozen_v2_baseline_immutable_versions_and_append_successor() -> None:
    assert ep.FROZEN_V2_DOCUMENT_SHA256 == (
        "9fb456e1ae4e7b271c8048152f9019552fbc2c34609809a4f66c8cb45670451f"
    )
    body = _protocol_body()
    body["baseline_document_sha256"] = "0" * 64
    _assert_code("invalid_baseline_document", ep.seal_protocol, body)

    body = _protocol_body()
    body["supersedes"] = "1" * 64
    _assert_code("invalid_supersedes", ep.seal_protocol, body)

    body = _protocol_body()
    body["changes"] = ["sneaky edit"]
    _assert_code("invalid_changes", ep.seal_protocol, body)

    v2 = _protocol()
    successor = copy.deepcopy(v2)
    successor.pop("protocol_sha256")
    successor["protocol_version"] = 3
    successor["supersedes"] = v2["protocol_sha256"]
    successor["changes"] = ["tighten guest seconds per case"]
    successor["budgets"]["guest_seconds_per_case"] = 20
    v3 = ep.append_protocol_successor(v2, successor)
    assert v2["protocol_version"] == 2
    assert v2["supersedes"] is None
    assert v2["changes"] == []
    assert v3["protocol_version"] == 3
    assert v3["supersedes"] == v2["protocol_sha256"]
    assert v3["changes"] == ["tighten guest seconds per case"]
    assert ep.validate_protocol_chain([v2, v3]) == [v2, v3]

    v4_body = copy.deepcopy(v3)
    v4_body.pop("protocol_sha256")
    v4_body["protocol_version"] = 4
    v4_body["supersedes"] = v3["protocol_sha256"]
    v4_body["changes"] = ["document additional discovery trial"]
    v4 = ep.append_protocol_successor(v3, v4_body)
    assert ep.validate_protocol_chain([v2, v3, v4]) == [v2, v3, v4]

    # A version 3 without supersedes/changes fails before chain validation.
    bad = copy.deepcopy(v2)
    bad.pop("protocol_sha256")
    bad["protocol_version"] = 3
    bad["supersedes"] = None
    _assert_code("invalid_supersedes", ep.seal_protocol, bad)
    bad = copy.deepcopy(v2)
    bad.pop("protocol_sha256")
    bad["protocol_version"] = 3
    bad["supersedes"] = v2["protocol_sha256"]
    bad["changes"] = []
    _assert_code("invalid_changes", ep.seal_protocol, bad)

    # Starting a chain at V3 is not allowed; a V2 duplicate/hash reuse is rejected.
    _assert_code("invalid_protocol_chain", ep.validate_protocol_chain, [v3])
    _assert_code("duplicate_protocol_hash", ep.validate_protocol_chain, [v2, v2])
    # Replacing V2 content while keeping its old hash fails.
    overwritten = copy.deepcopy(v2)
    overwritten["protocol_id"] = "hijacked-v2"
    _assert_code("protocol_hash_mismatch", ep.validate_protocol, overwritten)
    # Trying to append an unchanged V2 as successor fails.
    _assert_code("duplicate_protocol_hash", ep.append_protocol_successor, v2, v2)
    # Skipped version, wrong supersedes, changed protocol id and baseline all fail.
    skipped = copy.deepcopy(v3)
    skipped.pop("protocol_sha256")
    skipped["protocol_version"] = 5
    skipped["supersedes"] = v2["protocol_sha256"]
    _assert_code(
        "invalid_protocol_chain",
        ep.validate_protocol_chain,
        [v2, ep.seal_protocol(skipped)],
    )
    wrong_link = copy.deepcopy(v3)
    wrong_link.pop("protocol_sha256")
    wrong_link["protocol_version"] = 3
    wrong_link["supersedes"] = "9" * 64
    _assert_code(
        "invalid_supersedes",
        ep.validate_protocol_chain,
        [v2, ep.seal_protocol(wrong_link)],
    )
    wrong_id = copy.deepcopy(v3)
    wrong_id.pop("protocol_sha256")
    wrong_id["protocol_id"] = "other-protocol"
    _assert_code(
        "invalid_protocol_chain",
        ep.validate_protocol_chain,
        [v2, ep.seal_protocol(wrong_id)],
    )
    wrong_baseline = copy.deepcopy(v3)
    wrong_baseline.pop("protocol_sha256")
    wrong_baseline["protocol_version"] = 3
    wrong_baseline["supersedes"] = v2["protocol_sha256"]
    wrong_baseline["baseline_document_sha256"] = "0" * 64
    _assert_code("invalid_baseline_document", ep.seal_protocol, wrong_baseline)
    _assert_code("invalid_protocol_chain", ep.validate_protocol_chain, [])


def test_protocol_chain_pins_canonical_v2_root_and_rejects_forged_roots() -> None:
    v2 = _protocol()
    assert (
        ep.FROZEN_V2_PROTOCOL_SHA256
        == "16d7fcc174c39ee543e6d9d95239c915e69843a4f4289c1444d596daa9056424"
    )
    assert v2["protocol_sha256"] == ep.FROZEN_V2_PROTOCOL_SHA256
    assert ep.validate_protocol_chain([v2]) == [v2]
    assert ep.validate_protocol_chain([v2], trusted_root_sha256=v2["protocol_sha256"]) == [v2]

    # A forged alternative V2 body (valid protocol shape, different root) is
    # rejected by the pinned root, with or without a consistent successor.
    forged_body = _protocol_body()
    forged_body["budgets"]["tokens_per_case"] = 12345
    forged = ep.seal_protocol(forged_body)
    assert forged["protocol_sha256"] != v2["protocol_sha256"]
    _assert_code("invalid_protocol_root", ep.validate_protocol_chain, [forged])
    forged_v3 = copy.deepcopy(forged)
    forged_v3.pop("protocol_sha256")
    forged_v3["protocol_version"] = 3
    forged_v3["supersedes"] = forged["protocol_sha256"]
    forged_v3["changes"] = ["forged successor"]
    forged_successor = ep.append_protocol_successor(forged, forged_v3)
    _assert_code("invalid_protocol_root", ep.validate_protocol_chain, [forged, forged_successor])
    # An explicit external trusted root must match; malformed/mismatched roots
    # fail closed. Default remains the pinned canonical V2 root.
    _assert_code(
        "invalid_protocol_root",
        ep.validate_protocol_chain,
        [v2],
        trusted_root_sha256=forged["protocol_sha256"],
    )
    _assert_code(
        "invalid_protocol_root",
        ep.validate_protocol_chain,
        [forged],
        trusted_root_sha256=v2["protocol_sha256"],
    )
    _assert_code(
        "invalid_trusted_root",
        ep.validate_protocol_chain,
        [v2],
        trusted_root_sha256="not-hex",
    )
    _assert_code(
        "invalid_trusted_root",
        ep.validate_protocol_chain,
        [v2],
        trusted_root_sha256="A" * 64,
    )


def test_four_arms_are_fixed_and_cannot_be_overridden() -> None:
    body = _protocol_body()
    ep.seal_protocol(body)
    mutations = []
    missing = copy.deepcopy(body["arms"])
    missing.pop()
    mutations.append(({**body, "arms": missing}, "invalid_arms"))
    duplicate = copy.deepcopy(body["arms"])
    duplicate[3] = copy.deepcopy(duplicate[0])
    mutations.append(({**body, "arms": duplicate}, "invalid_arms"))
    swapped = copy.deepcopy(body["arms"])
    swapped[0], swapped[1] = swapped[1], swapped[0]
    mutations.append(({**body, "arms": swapped}, "invalid_arms"))
    wrong_role = copy.deepcopy(body["arms"])
    wrong_role[0]["role"] = "candidate_skill"
    mutations.append(({**body, "arms": wrong_role}, "invalid_arm"))
    wrong_injection = copy.deepcopy(body["arms"])
    wrong_injection[3]["injection"] = "none"
    mutations.append(({**body, "arms": wrong_injection}, "invalid_arm"))
    extra_key = copy.deepcopy(body["arms"])
    extra_key[2]["model"] = "override"
    mutations.append(({**body, "arms": extra_key}, "invalid_arm"))
    for mutated, code in mutations:
        _assert_code(code, ep.seal_protocol, mutated)


def test_metrics_require_primary_safety_and_secondary_endpoints() -> None:
    body = _protocol_body()
    ep.seal_protocol(body)
    missing = copy.deepcopy(body)
    missing["metrics"]["safety"].remove("oracle_failures")
    _assert_code("invalid_metrics", ep.seal_protocol, missing)
    missing = copy.deepcopy(body)
    missing["metrics"]["secondary"].remove("guest_seconds")
    _assert_code("invalid_metrics", ep.seal_protocol, missing)
    duplicate = copy.deepcopy(body)
    duplicate["metrics"]["secondary"].append("rounds")
    _assert_code("invalid_metrics", ep.seal_protocol, duplicate)
    wrong_primary = copy.deepcopy(body)
    wrong_primary["metrics"]["primary"] = ["rounds"]
    _assert_code("invalid_metrics", ep.seal_protocol, wrong_primary)
    extra_primary = copy.deepcopy(body)
    extra_primary["metrics"]["primary"].append("rounds")
    _assert_code("invalid_metrics", ep.seal_protocol, extra_primary)
    extra = copy.deepcopy(body)
    extra["metrics"]["secondary"].append("extra_metric")
    sealed = ep.seal_protocol(extra)
    assert "extra_metric" in sealed["metrics"]["secondary"]
    empty = copy.deepcopy(body)
    empty["metrics"]["safety"] = []
    _assert_code("invalid_metrics", ep.seal_protocol, empty)
    non_string = copy.deepcopy(body)
    non_string["metrics"]["secondary"][0] = 3
    _assert_code("invalid_metrics", ep.seal_protocol, non_string)


def test_minimum_data_requires_two_families_two_classes_and_forty_sealed() -> None:
    body = _protocol_body()
    ep.seal_protocol(body)
    for field, value in (
        ("binary_families", 1),
        ("defect_classes", 1),
        ("sealed_final_test_cases", 39),
    ):
        mutated = copy.deepcopy(body)
        mutated["minimum_data"][field] = value
        _assert_code("invalid_minimum_data", ep.seal_protocol, mutated)
    for field in ("binary_families", "defect_classes", "sealed_final_test_cases"):
        mutated = copy.deepcopy(body)
        mutated["minimum_data"][field] = True
        _assert_code("invalid_minimum_data", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    mutated["minimum_data"]["extra"] = 1
    _assert_code("invalid_minimum_data", ep.seal_protocol, mutated)


def test_budgets_stop_rules_controls_claims_and_status_fail_closed() -> None:
    body = _protocol_body()
    ep.seal_protocol(body)

    for key, value in (
        ("attempts_per_case", 0),
        ("tokens_per_case", -1),
        ("wall_seconds_per_case", float("nan")),
        ("guest_seconds_per_case", float("inf")),
        ("provider_calls_per_case", -1),
        ("human_review_minutes_per_case", True),
    ):
        mutated = copy.deepcopy(body)
        mutated["budgets"][key] = value
        _assert_code("invalid_budgets", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    del mutated["budgets"]["provider_calls_per_case"]
    _assert_code("invalid_budgets", ep.seal_protocol, mutated)

    for key, value in (
        ("stop_on_false_accept", False),
        ("stop_on_verifier_failure", False),
        ("stop_on_oracle_failure", False),
        ("stop_on_infrastructure_corruption", False),
        ("stop_on_budget_exhaustion", False),
        ("allow_interim_efficacy_stop", True),
        ("stop_on_false_accept", "yes"),
    ):
        mutated = copy.deepcopy(body)
        mutated["stop_rules"][key] = value
        _assert_code("invalid_stop_rules", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    del mutated["stop_rules"]["allow_interim_efficacy_stop"]
    _assert_code("invalid_stop_rules", ep.seal_protocol, mutated)

    for key, value in (
        ("repetitions", 1),
        ("seed", -1),
        ("sampling", {}),
        ("system_prompt_sha256", "bad"),
        ("engine_sha256", "A" * 64),
        ("provider", ""),
        ("guest_profile", " "),
        ("oracle_version", ""),
    ):
        mutated = copy.deepcopy(body)
        mutated["fixed_controls"][key] = value
        _assert_code("invalid_fixed_controls", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    mutated["fixed_controls"]["model"] = {"name": "m"}
    _assert_code("invalid_fixed_controls", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    mutated["fixed_controls"]["extra"] = "x"
    _assert_code("invalid_fixed_controls", ep.seal_protocol, mutated)

    for key in ep.CLAIMS:
        mutated = copy.deepcopy(body)
        mutated["claims"][key] = True
        _assert_code("invalid_claims", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    del mutated["claims"]["v2_complete"]
    _assert_code("invalid_claims", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    mutated["claims"]["extra"] = False
    _assert_code("invalid_claims", ep.seal_protocol, mutated)

    mutated = copy.deepcopy(body)
    mutated["status"] = "APPROVED"
    _assert_code("invalid_status", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    mutated["approval_roles"] = ["M1", "Owner"]
    _assert_code("invalid_approval_roles", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    mutated["approval_roles"] = ["M1", "M4", "Owner", "M4"]
    _assert_code("invalid_approval_roles", ep.seal_protocol, mutated)

    mutated = copy.deepcopy(body)
    mutated["evidence_policy"]["cross_kind_aggregation_allowed"] = True
    _assert_code("invalid_evidence_policy", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    mutated["evidence_policy"]["separate_kinds"].remove("negative_run")
    _assert_code("invalid_evidence_policy", ep.seal_protocol, mutated)
    mutated = copy.deepcopy(body)
    mutated["evidence_policy"]["separate_kinds"].append("negative_run")
    _assert_code("invalid_evidence_policy", ep.seal_protocol, mutated)


def test_protocol_against_corpus_enforces_scale_oracle_binding_and_hash() -> None:
    protocol = _protocol()
    corpus = _corpus(protocol)
    result = ep.validate_protocol_against_corpus(protocol, corpus, now=NOW)
    assert result["protocol_sha256"] == protocol["protocol_sha256"]
    assert result["sealed_final_test_cases"] == 40
    assert result["sealed_final_test_declared_cases"] == 40
    assert result["sealed_final_test_excluded_cases"] == 0
    assert (
        result["sealed_final_test_denominator"] == "supported_and_prepared_sealed_final_test_cases"
    )
    assert result["binary_families"] == ["sealed-a", "sealed-b"]
    assert result["defect_classes"] == ["CWE-121", "CWE-134"]
    assert result["family_class_pairs"] == [
        ["sealed-a", "CWE-121"],
        ["sealed-a", "CWE-134"],
        ["sealed-b", "CWE-121"],
        ["sealed-b", "CWE-134"],
    ]
    assert result["cross_coverage_verified"] is True

    # Explicit now is required and custody expiry fails closed (corpus errors).
    with pytest.raises(cm.CorpusManifestError) as now_exc:
        ep.validate_protocol_against_corpus(protocol, corpus)
    assert now_exc.value.code == "explicit_now_required"
    with pytest.raises(cm.CorpusManifestError) as exp_exc:
        ep.validate_protocol_against_corpus(protocol, corpus, now=EXPIRY)
    assert exp_exc.value.code == "custody_expired"

    # Global distinct families/classes are not enough: A-X/B-Y lacks 2x2
    # family x class cross-coverage and is rejected.
    _assert_code(
        "minimum_scale_not_met",
        ep.validate_protocol_against_corpus,
        protocol,
        _corpus(protocol, sealed_cross_coverage=False),
        now=NOW,
    )
    with pytest.raises(ep.ExperimentProtocolError) as cross_exc:
        ep.validate_protocol_against_corpus(
            protocol, _corpus(protocol, sealed_cross_coverage=False), now=NOW
        )
    assert cross_exc.value.code == "minimum_scale_not_met"
    assert "cross-coverage" in str(cross_exc.value)

    # Unsupported/unprepared sealed cases are excluded from the minimum
    # denominator: 40 declared with one excluded has only 39 eligible.
    for kwargs in ({"unsupported_sealed": 1}, {"unprepared_sealed": 1}):
        _assert_code(
            "minimum_scale_not_met",
            ep.validate_protocol_against_corpus,
            protocol,
            _corpus(protocol, **kwargs),
            now=NOW,
        )
    # 41 declared with one excluded still has 40 eligible and cross-coverage;
    # the result reports both declared and eligible counts explicitly.
    mixed = _corpus(protocol, sealed_count=41, unsupported_sealed=1)
    mixed_result = ep.validate_protocol_against_corpus(protocol, mixed, now=NOW)
    assert mixed_result["sealed_final_test_cases"] == 40
    assert mixed_result["sealed_final_test_declared_cases"] == 41
    assert mixed_result["sealed_final_test_excluded_cases"] == 1
    assert mixed_result["cross_coverage_verified"] is True

    _assert_code(
        "minimum_scale_not_met",
        ep.validate_protocol_against_corpus,
        protocol,
        _corpus(protocol, sealed_count=39),
        now=NOW,
    )
    _assert_code(
        "minimum_scale_not_met",
        ep.validate_protocol_against_corpus,
        protocol,
        _corpus(protocol, families=("sealed-a",)),
        now=NOW,
    )
    _assert_code(
        "minimum_scale_not_met",
        ep.validate_protocol_against_corpus,
        protocol,
        _corpus(protocol, defect_classes=("CWE-121",)),
        now=NOW,
    )
    _assert_code(
        "oracle_version_mismatch",
        ep.validate_protocol_against_corpus,
        protocol,
        _corpus(protocol, oracle_version="other-oracle"),
        now=NOW,
    )

    # Protocol hash binding mismatch.
    other = copy.deepcopy(_protocol_body())
    other["budgets"]["tokens_per_case"] = 500
    other_protocol = ep.seal_protocol(other)
    _assert_code(
        "corpus_protocol_mismatch",
        ep.validate_protocol_against_corpus,
        protocol,
        _corpus(other_protocol),
        now=NOW,
    )
    _assert_code(
        "corpus_protocol_mismatch",
        ep.validate_protocol_against_corpus,
        other_protocol,
        corpus,
        now=NOW,
    )

    # Higher declared minima are enforced against the same corpus.
    strict = copy.deepcopy(_protocol_body())
    strict["minimum_data"]["sealed_final_test_cases"] = 41
    strict_protocol = ep.seal_protocol(strict)
    _assert_code(
        "minimum_scale_not_met",
        ep.validate_protocol_against_corpus,
        strict_protocol,
        _corpus(strict_protocol, sealed_count=40),
        now=NOW,
    )

    # Tampered corpus/manifest fails before any scale claim.
    tampered = copy.deepcopy(corpus)
    tampered["cases"][0]["license"] = "changed"
    for call in (
        lambda: cm.validate_corpus_manifest(tampered, now=NOW),
        lambda: ep.validate_protocol_against_corpus(protocol, tampered, now=NOW),
    ):
        with pytest.raises(cm.CorpusManifestError) as exc:
            call()
        assert exc.value.code == "split_hash_mismatch"
