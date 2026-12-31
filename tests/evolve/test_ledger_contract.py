"""Differential tests for the canonical evolve ledger/critic/scope contract (A9/F4).

Uses committed real #484/#495 ledger goldens and a shape-normalized #495 memory
hints vector; tests are pure in-memory (no provider/guest/verifier/ledger write,
no unmerged branch imports). Module:evolve only.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from pipeline.evolve import ledger_contract as lc

FIXTURES = Path(__file__).with_name("fixtures") / "ledger_contract"
SHARED_HIDDEN_TRUTH_VECTORS = Path(__file__).with_name("fixtures") / "hidden_truth_vectors.json"
HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _sha(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


def _golden_ledger(name: str = "se03_ledger_reject_accept.json") -> dict:
    return _load(name)


def _error_code(func, *args, **kwargs) -> str:
    with pytest.raises(lc.CanonicalContractError) as excinfo:
        func(*args, **kwargs)
    return excinfo.value.code


def _accepted_entry(ledger: dict) -> dict:
    return next(entry for entry in ledger["history"] if entry["accepted"] is True)


def _source_binding_envelope(ledger: dict) -> tuple[dict, dict]:
    entry = _accepted_entry(ledger)
    source = copy.deepcopy(entry["critic_record"])
    gate_sha = entry["proposal_sha256"]
    history_sha = lc.gate_history_entry_sha256(entry)
    binding = lc._build_critic_source_binding(
        source,
        gate_proposal_sha256=gate_sha,
        gate_history_entry_sha256=history_sha,
    )
    body = {
        "schema_version": 1,
        "authority": lc.CRITIC_AUTHORITY,
        "mode": "production",
        "judge_id": source["judge_id"],
        "judge_version": source["judge_version"],
        "judge_called": True,
        "proposal_id": entry["payload"].get("proposal_id"),
        "proposal_sha256": gate_sha,
        "source_critic_record": copy.deepcopy(source),
        "critic_source_binding": copy.deepcopy(binding),
        "prompt_sha256": source["prompt_sha256"],
        "fit_evidence_sha256": source["fit_evidence_sha256"],
        "input_sha256": source["input_sha256"],
        "visible_inputs": source["visible_inputs"],
        "sealed_visible": False,
        "hidden_truth_included": False,
        "output": copy.deepcopy(source["output"]),
        "output_sha256": source["output_sha256"],
        "verdict": copy.deepcopy(source["verdict"]),
    }
    for field in lc._CRITIC_SOURCE_ALLOWED_FIELDS:
        body[field] = binding[field]
    body["record_id"] = _sha(
        {k: v for k, v in body.items() if k not in ("record_id", "output", "raw_verdict")}
    )
    return body, binding


def _attach_envelope(ledger: dict, envelope: dict) -> dict:
    out = copy.deepcopy(ledger)
    entry = _accepted_entry(out)
    entry["critic_record"] = copy.deepcopy(envelope)
    entry["decision"]["critic_record"] = copy.deepcopy(envelope)
    entry["decision"]["critic_record_id"] = envelope["record_id"]
    entry["decision"]["critic_record_sha256"] = lc.critic_record_envelope_sha256(envelope)
    entry["decision"]["source_proposal_sha256"] = envelope["proposal_sha256"]
    entry["decision"]["critic_source_binding"] = copy.deepcopy(envelope["critic_source_binding"])
    entry["decision"]["hash_domains"] = {
        "critic_record_body_sha256": envelope["critic_source_binding"]["critic_record_body_sha256"],
        "critic_record_envelope_sha256": envelope["critic_source_binding"][
            "critic_record_envelope_sha256"
        ],
        "gate_proposal_sha256": envelope["critic_source_binding"]["gate_proposal_sha256"],
        "gate_history_entry_sha256": envelope["critic_source_binding"]["gate_history_entry_sha256"],
    }
    return out


def _normalize_hints(value):
    if isinstance(value, dict):
        return {k: _normalize_hints(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_hints(v) for v in value]
    if value == "<sha256>":
        return HEX_A
    if isinstance(value, str) and "<sha256>" in value:
        return value.replace("<sha256>", HEX_A)
    return value


def _hints_vector() -> dict:
    return _normalize_hints(_load("repair_memory_hints_v1_shape_fixture.json"))


# --- hash domains ---------------------------------------------------------


def test_hash_domains_are_separate_and_match_golden_vectors() -> None:
    ledger = _golden_ledger()
    entry = _accepted_entry(ledger)
    source = entry["critic_record"]
    body_hash = lc.critic_record_body_sha256(source)
    envelope_hash = lc.critic_record_envelope_sha256(source)
    assert body_hash == source["record_id"]
    assert envelope_hash == _sha(source)
    assert body_hash != envelope_hash
    assert lc.gate_proposal_sha256(entry["payload"]) == entry["proposal_sha256"]
    assert lc.gate_proposal_sha256(entry["payload"]) != lc.gate_history_entry_sha256(entry)
    assert lc.gate_history_entry_sha256(entry) == _sha(
        {k: v for k, v in entry.items() if k not in ("decision", "critic_record")}
    )
    manifest = _load("golden_manifest.json")
    for name, info in manifest["fixtures"].items():
        assert hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest() == info["sha256"]


def test_plain_critic_hidden_truth_included_canonical_body_hash() -> None:
    # M1 review finding 2 / W1-L7: canonical body hash includes
    # hidden_truth_included; old excluding-flag record_id is rejected, never
    # auto-converted.
    ledger = _golden_ledger()
    critic = copy.deepcopy(_accepted_entry(ledger)["critic_record"])
    critic["hidden_truth_included"] = False
    canonical_id = lc.critic_record_body_sha256(critic)
    old_body = {
        key: value
        for key, value in critic.items()
        if key not in ("record_id", "output", "raw_verdict", "hidden_truth_included")
    }
    old_id = _sha(old_body)
    assert canonical_id != old_id
    canonical = copy.deepcopy(critic)
    canonical["record_id"] = canonical_id
    assert lc.validate_critic_record(canonical, require_approved=True) == canonical
    legacy = copy.deepcopy(critic)
    legacy["record_id"] = old_id
    before = copy.deepcopy(legacy)
    assert (
        _error_code(lc.validate_critic_record, legacy, require_approved=True)
        == "critic_record_body_sha256_mismatch"
    )
    assert legacy == before  # no automatic conversion/mutation of old hash


# --- GateLedgerV1 / GateHistoryEntryV1 / AcceptedGateDecisionV1 ----------


@pytest.mark.parametrize(
    "name",
    [
        "se03_ledger_reject_only.json",
        "se03_ledger_reject_accept.json",
        "se03_ledger_reject_accept_reject.json",
        "se03_ledger_reject_accept_retire.json",
    ],
)
def test_real_484_merged_loop_golden_ledgers_validate(name: str) -> None:
    ledger = _load(name)
    validated = lc.validate_gate_ledger(ledger)
    assert validated == ledger
    assert lc.validate_gate_ledger(validated) == validated


def test_real_484_golden_decision_critic_and_source_hashes() -> None:
    ledger = _golden_ledger()
    entry = _accepted_entry(ledger)
    assert entry["decision"]["stage"] == "gate"
    assert entry["decision"]["critic_record"] == entry["critic_record"]
    assert entry["decision"]["source_proposal_sha256"] == entry["critic_record"]["proposal_sha256"]
    assert entry["proposal_sha256"] == _sha(entry["payload"])
    assert entry["decision"]["payload"] == entry["payload"]
    assert (
        lc.validate_critic_record(entry["critic_record"], require_approved=True)
        == entry["critic_record"]
    )
    assert lc.validate_critic_source_binding  # public API


def test_accepted_entry_without_decision_or_gate_is_rejected() -> None:
    ledger = _golden_ledger()
    for field in ("decision", "gate", "payload", "critic_record", "accepted_changes"):
        mutated = copy.deepcopy(ledger)
        target = _accepted_entry(mutated)
        target.pop(field)
        assert _error_code(lc.validate_gate_ledger, mutated) in {
            "missing_decision_or_payload",
            "missing_decision_or_gate",
            "invalid_history_entry",
        }
    # Gate-only provenance (no real critic approval) is rejected.
    gate_only = copy.deepcopy(ledger)
    target = _accepted_entry(gate_only)
    target["critic_record"] = {
        **{k: v for k, v in target["critic_record"].items() if k not in ("output",)},
        "authority": lc.GATE_ONLY_AUTHORITY,
        "mode": lc.GATE_ONLY_MODE,
        "judge_called": False,
        "verdict": {"ok": True, "reason": "gate accepted", "stage": "gate"},
    }
    target["decision"]["critic_record"] = target["critic_record"]
    assert _error_code(lc.validate_gate_ledger, gate_only) in {
        "critic_not_production",
        "critic_not_called",
        "critic_not_approved",
    }


def test_decision_missing_stage_or_mismatched_payload_rejected() -> None:
    ledger = _golden_ledger()
    mutated = copy.deepcopy(ledger)
    _accepted_entry(mutated)["decision"].pop("stage")
    assert _error_code(lc.validate_gate_ledger, mutated) == "missing_decision_stage"
    mutated = copy.deepcopy(ledger)
    _accepted_entry(mutated)["decision"]["payload"] = {"tampered": True}
    assert _error_code(lc.validate_gate_ledger, mutated) == "decision_payload_mismatch"
    mutated = copy.deepcopy(ledger)
    _accepted_entry(mutated)["decision"]["source_proposal_sha256"] = "0" * 64
    assert _error_code(lc.validate_gate_ledger, mutated) == "decision_source_proposal_mismatch"
    mutated = copy.deepcopy(ledger)
    _accepted_entry(mutated)["decision"]["critic_record_id"] = "0" * 64
    assert _error_code(lc.validate_gate_ledger, mutated) == "decision_critic_record_id_mismatch"


def test_record_rejection_and_rejected_gate_entries_validate() -> None:
    reject_only = _golden_ledger("se03_ledger_reject_only.json")
    assert lc.validate_gate_ledger(reject_only) == reject_only
    assert reject_only["history"][0]["accepted"] is False
    retired = _golden_ledger("se03_ledger_reject_accept_retire.json")
    assert lc.validate_gate_ledger(retired) == retired
    # Rejection payload hash is bound; tamper fails.
    tampered = copy.deepcopy(reject_only)
    tampered["history"][0]["payload"]["proposal_id"] = "tampered"
    assert _error_code(lc.validate_gate_ledger, tampered) == "proposal_sha256_mismatch"


# --- CriticRecordV1 / CriticSourceBindingV1 (#497 D2/D3) -------------------


def test_source_bound_envelope_validates_and_source_tamper_rejected() -> None:
    ledger = _golden_ledger()
    envelope, binding = _source_binding_envelope(ledger)
    entry = _accepted_entry(ledger)
    assert (
        lc.validate_critic_source_binding(
            envelope,
            entry_proposal_sha256=entry["proposal_sha256"],
            entry_core_sha256=lc.gate_history_entry_sha256(entry),
        )
        == binding
    )
    assert lc.validate_critic_record(envelope, require_approved=True) == envelope
    bound_ledger = _attach_envelope(ledger, envelope)
    assert lc.validate_gate_ledger(bound_ledger) == bound_ledger
    # F2: every source_* field and the binding are validated; tampering any of them fails.
    for field in (
        "source_proposal_id",
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_judge_id",
        "source_judge_version",
        "source_prompt_sha256",
    ):
        tampered = copy.deepcopy(envelope)
        if field.endswith("_sha256"):
            tampered[field] = "0" * 64
        else:
            tampered[field] = tampered[field] + "-tampered"
        with pytest.raises(lc.CanonicalContractError):
            lc.validate_critic_record(tampered, require_approved=True)
    tampered_binding = copy.deepcopy(envelope)
    tampered_binding["critic_source_binding"]["source_critic_record_sha256"] = "0" * 64
    assert _error_code(lc.validate_critic_record, tampered_binding, require_approved=True) in {
        "critic_source_binding_mismatch",
        "critic_record_envelope_sha256_mismatch",
    }
    tampered_nested = copy.deepcopy(envelope)
    tampered_nested["source_critic_record"]["output"]["label"] = "tampered"
    with pytest.raises(lc.CanonicalContractError):
        lc.validate_critic_record(tampered_nested, require_approved=True)
    # Source-bound ledger tamper is rejected end-to-end.
    bad_ledger = copy.deepcopy(bound_ledger)
    bad_entry = _accepted_entry(bad_ledger)
    bad_entry["critic_record"]["source_critic_record_id"] = "0" * 64
    with pytest.raises(lc.CanonicalContractError):
        lc.validate_gate_ledger(bad_ledger)


# --- hidden truth policy (F1) ---------------------------------------------


def test_hidden_truth_policy_allows_legitimate_reason_label_and_rejects_nested_escaped() -> None:
    policy = lc.validate_hidden_truth_scan_policy(lc.HIDDEN_TRUTH_SCAN_POLICY_V1)
    assert lc.validate_hidden_truth_scan_policy(policy) == lc.HIDDEN_TRUTH_SCAN_POLICY_V1
    # Legitimate reason/label in opaque raw gate/critic payloads are allowed.
    lc.scan_hidden_truth(
        {"label": "approved", "reason": "critic approved", "verdict": {"ok": True}}, mode="opaque"
    )
    # Hidden-truth keys are rejected nested, escaped/zero-width and fullwidth.
    for key in (
        "truth_defect_site",
        "expected_candidate",
        "hidden_truth_included",
        "sealed_visible",
        "holdout_case",
        "answer_key",
        "hidd\u200ben_truth",
        "expec\u200bted_candidate",
        "gold-label",
        "\uff45\uff58\uff50\uff45\uff43\uff54\uff45\uff44_candidate",
    ):
        with pytest.raises(lc.CanonicalContractError) as excinfo:
            lc.scan_hidden_truth({"outer": {"nested": {key: "x"}}}, mode="opaque")
        assert excinfo.value.code == "hidden_truth_forbidden"
    # Explicit flags may be present only false; label is rejected in derived memory fields.
    lc.scan_hidden_truth({"hidden_truth_included": False, "sealed_visible": False}, mode="derived")
    with pytest.raises(lc.CanonicalContractError):
        lc.scan_hidden_truth({"hidden_truth_included": True}, mode="derived")
    with pytest.raises(lc.CanonicalContractError):
        lc.scan_hidden_truth({"label": "x"}, mode="derived")


def test_ledger_rejects_hidden_truth_in_active_skill_decision_and_critic_output() -> None:
    ledger = _golden_ledger()
    for mutate in (
        lambda d: d["active_skills"][0].update({"truth_defect_site": {"address": "0x1"}}),
        lambda d: d["active_skills"][0].update({"expected_candidate": "x"}),
        lambda d: _accepted_entry(d)["decision"].update({"truth_defect_site": "x"}),
        lambda d: _accepted_entry(d)["payload"].update({"hidden_expected": "x"}),
        lambda d: _accepted_entry(d)["gate"].update({"nested": {"answer_key": "x"}}),
    ):
        mutated = copy.deepcopy(ledger)
        mutate(mutated)
        assert _error_code(lc.validate_gate_ledger, mutated) == "hidden_truth_forbidden"
    # Legitimate reason/label inside raw critic output and opaque decision are accepted.
    mutated = copy.deepcopy(ledger)
    entry = _accepted_entry(mutated)
    lc.scan_hidden_truth(entry["critic_record"]["output"], mode="opaque")
    assert isinstance(entry["critic_record"]["output"].get("label"), str)
    assert isinstance(entry["critic_record"]["output"].get("reason"), str)
    entry["decision"]["reason"] = "gate accepted"
    assert lc.validate_gate_ledger(mutated) == mutated


# --- F4 Option B target projection ----------------------------------------


def test_multi_target_projection_selects_exact_scope_and_audits_others() -> None:
    ledger = _golden_ledger()
    # Re-target the second approved active skill (skill-b) to target B scope.
    multi = copy.deepcopy(ledger)
    target_b_skill = next(skill for skill in multi["active_skills"] if skill["id"] == "skill-b")
    target_b_skill.update(
        {
            "binary_sha256": HEX_B,
            "contract_sha256": HEX_B,
            "defect_class": "cwe-122",
        }
    )
    validated = lc.validate_gate_ledger(multi)
    proj_a = lc.project_gate_ledger_for_target(
        validated,
        target={"binary_sha256": HEX_A, "contract_sha256": HEX_A, "defect_class": "cwe-121"},
    )
    proj_b = lc.project_gate_ledger_for_target(
        validated, binary_sha256=HEX_B, contract_sha256=HEX_B, defect_class="cwe-122"
    )
    assert proj_a["kind"] == lc.TARGET_SCOPED_GATE_PROJECTION_KIND
    assert proj_a["authority"] == "full_gate_ledger"
    assert proj_a["selected_skill_ids"] == ["skill-a"]
    assert [s["id"] for s in proj_a["selected_skills"]] == ["skill-a"]
    assert proj_a["audit"]["selected_count"] == 1
    assert proj_a["audit"]["non_selected_count"] == 1
    reasons = {
        row["skill_id"]: row["filter_reason"] for row in proj_a["audit"]["non_selected_skills"]
    }
    assert (
        reasons["skill-b"]
        == "binary_sha256_mismatch+contract_sha256_mismatch+defect_class_mismatch"
    )
    assert proj_b["selected_skill_ids"] == ["skill-b"]
    assert proj_b["audit"]["selected_count"] == 1
    assert proj_b["audit"]["non_selected_count"] == 1
    assert proj_a["target_sha256"] != proj_b["target_sha256"]
    assert proj_a["selected_skill_ids_sha256"] != proj_b["selected_skill_ids_sha256"]
    assert proj_a["ledger_sha256"] == proj_b["ledger_sha256"]
    assert proj_a["ledger_revision"] == 2
    assert proj_a["snapshot_binding"] == {
        "ledger_sha256": proj_a["ledger_sha256"],
        "ledger_revision": 2,
        "selected_skill_ids_sha256": proj_a["selected_skill_ids_sha256"],
        "omission_audit_sha256": proj_a["omission_audit_sha256"],
        "filter_policy_version": lc.TARGET_FILTER_POLICY_VERSION,
        "target_sha256": proj_a["target_sha256"],
    }
    assert proj_a["omission_audit_sha256"] == _sha(proj_a["audit"])
    assert proj_a["snapshot_binding"]["omission_audit_sha256"] == proj_a["omission_audit_sha256"]
    assert lc.validate_target_scoped_gate_projection(proj_a, ledger=validated) == proj_a
    assert lc.validate_target_scoped_gate_projection(proj_b, ledger=validated) == proj_b
    # Deterministic: same input/projection twice; no mutation.
    assert lc.project_gate_ledger_for_target(validated, target=proj_a["target"]) == proj_a
    # Tampered snapshot binding/target/selected ids are rejected.
    for mutator in (
        lambda p: p["snapshot_binding"].update({"ledger_revision": 3}),
        lambda p: p.update({"target_sha256": "0" * 64}),
        lambda p: p["selected_skill_ids"].append("injected"),
        lambda p: p["selected_skills"][0].update({"binary_sha256": "0" * 64}),
        lambda p: p["audit"]["non_selected_skills"][0].update({"filter_reason": ""}),
    ):
        tampered = copy.deepcopy(proj_a)
        mutator(tampered)
        with pytest.raises(lc.CanonicalContractError):
            lc.validate_target_scoped_gate_projection(tampered, ledger=validated)


def test_projection_stale_on_ledger_revision_change_and_legacy_unscoped_rejected() -> None:
    rev2 = _golden_ledger("se03_ledger_reject_accept.json")
    rev3 = _golden_ledger("se03_ledger_reject_accept_reject.json")
    proj = lc.project_gate_ledger_for_target(
        rev2, binary_sha256=HEX_A, contract_sha256=HEX_A, defect_class="cwe-121"
    )
    # Ledger revision/SHA change makes the old projection stale.
    assert (
        _error_code(lc.validate_target_scoped_gate_projection, proj, ledger=rev3)
        == "stale_ledger_revision"
    )
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            proj,
            expected_projection_sha256=proj["projection_sha256"],
            expected_ledger_revision=3,
        )
        == "stale_ledger_revision"
    )
    assert (
        _error_code(
            lc.project_gate_ledger_for_target,
            rev3,
            binary_sha256=HEX_A,
            contract_sha256=HEX_A,
            defect_class="cwe-121",
            expected_ledger_revision=2,
        )
        == "stale_ledger_revision"
    )
    # Legacy unscoped active skills are rejected before projection (no silent skip).
    legacy = copy.deepcopy(rev2)
    legacy["active_skills"][0].pop("contract_sha256")
    assert _error_code(lc.validate_gate_ledger, legacy) == "legacy_unscoped_skill"
    assert (
        _error_code(
            lc.project_gate_ledger_for_target,
            legacy,
            binary_sha256=HEX_A,
            contract_sha256=HEX_A,
            defect_class="cwe-121",
        )
        == "legacy_unscoped_skill"
    )
    # Retired skills are never selected; their audit metadata is absent from selection.
    retired = _golden_ledger("se03_ledger_reject_accept_retire.json")
    proj_retired = lc.project_gate_ledger_for_target(
        retired, binary_sha256=HEX_A, contract_sha256=HEX_A, defect_class="cwe-121"
    )
    assert proj_retired["selected_skill_ids"] == ["skill-a"]
    assert proj_retired["audit"]["selected_count"] == 1
    assert proj_retired["ledger_revision"] == 3


# --- RepairMemoryHintsV1 ---------------------------------------------------


def test_hints_shape_vector_validates_with_placeholders_and_shape_normalized_strict() -> None:
    shape = _load("repair_memory_hints_v1_shape_fixture.json")
    assert lc.validate_repair_memory_hints(shape, allow_placeholders=True) == shape
    assert _error_code(lc.validate_repair_memory_hints, shape) == "invalid_repair_memory_hints"
    vector = _hints_vector()
    assert lc.validate_repair_memory_hints(vector) == vector
    assert vector["kind"] == lc.REPAIR_MEMORY_HINTS_KIND
    # Bad hash/claim/prompt-block/hint hidden key fail closed.
    tampered = copy.deepcopy(vector)
    tampered["snapshot_sha256"] = "not-a-hash"
    assert _error_code(lc.validate_repair_memory_hints, tampered) == "invalid_repair_memory_hints"
    tampered = copy.deepcopy(vector)
    tampered["claims"]["verified"] = True
    assert _error_code(lc.validate_repair_memory_hints, tampered) == "invalid_claims"
    tampered = copy.deepcopy(vector)
    tampered["prompt_block"] = tampered["prompt_block"].replace("check index", "tampered", 1)
    assert _error_code(lc.validate_repair_memory_hints, tampered) == "invalid_prompt_block"
    tampered = copy.deepcopy(vector)
    tampered["hints"][0]["expected_candidate"] = "x"
    assert _error_code(lc.validate_repair_memory_hints, tampered) == "invalid_hint"


def test_scope_and_hidden_policy_public_contracts() -> None:
    scope = lc.validate_gate_scope(
        {"binary_sha256": HEX_A, "contract_sha256": HEX_B, "defect_class": "cwe-121"}
    )
    assert scope["binary_sha256"] == HEX_A
    with pytest.raises(lc.CanonicalContractError):
        lc.validate_gate_scope({"binary_sha256": HEX_A, "contract_sha256": HEX_B})
    assert (
        lc.validate_hidden_truth_scan_policy(lc.HIDDEN_TRUTH_SCAN_POLICY_V1)["kind"]
        == "HiddenTruthScanPolicyV1"
    )


def test_shared_hidden_truth_vector_fixture_accept_reject_matrix() -> None:
    fixture = json.loads(SHARED_HIDDEN_TRUTH_VECTORS.read_text(encoding="utf-8"))
    assert fixture["kind"] == "HiddenTruthVectorFixtureV1"
    assert fixture["policy_version"] == "HiddenTruthScanPolicyV1"
    vectors = fixture["vectors"]
    assert len(vectors) >= 25
    rejects = [v for v in vectors if v["expect"] == "reject"]
    accepts = [v for v in vectors if v["expect"] == "accept"]
    assert rejects and accepts
    for vector in rejects:
        with pytest.raises(lc.CanonicalContractError) as excinfo:
            lc.scan_hidden_truth(vector["value"], mode=vector["mode"], path="$." + vector["id"])
        assert excinfo.value.code == "hidden_truth_forbidden", vector["id"]
    for vector in accepts:
        assert (
            lc.scan_hidden_truth(vector["value"], mode=vector["mode"], path="$." + vector["id"])
            == vector["value"]
        ), vector["id"]
    # Coverage of the required marker families and normalizations.
    reject_keys = {vector["key"] for vector in rejects}
    for expected_key in (
        "oracle",
        "training_data",
        "expected",
        "expected_candidate",
        "expected_answer",
        "expected_value",
        "ExpectedCandidate",
        "expectedCandidate",
        "Expected-Candidate",
        "exp\\u0065cted_candidate",
        "expected candidate",
        "golden",
        "golden_bytes",
        "answer",
        "answer_key",
        "sealed_notes",
        "holdout_info",
        "holdout_id",
        "hidden",
        "truth",
        "\uff45\uff58\uff50\uff45\uff43\uff54\uff45\uff44_candidate",
        "expec\u200bted_candidate",
        "\u043eracle",
    ):
        assert expected_key in reject_keys, expected_key
    # Legitimate reason/label in opaque maps and case-id map keys are accepted.
    by_id = {vector["id"]: vector for vector in accepts}
    assert "accept-label-opaque" in by_id
    assert "accept-case-ids-in-participation-map" in by_id
    assert "accept-reason-derived" in by_id


def test_decision_evidence_unknown_source_field_rejected_and_known_fields_bound() -> None:
    ledger = _golden_ledger()
    envelope, binding = _source_binding_envelope(ledger)
    bound = _attach_envelope(ledger, envelope)
    entry = _accepted_entry(bound)
    domains = {
        "critic_record_body_sha256": binding["critic_record_body_sha256"],
        "critic_record_envelope_sha256": binding["critic_record_envelope_sha256"],
        "gate_proposal_sha256": binding["gate_proposal_sha256"],
        "gate_history_entry_sha256": binding["gate_history_entry_sha256"],
    }
    evidence = {
        "gate_accepted": True,
        "gate_sha256": lc._sha256_json(entry["gate"]),
        "payload_sha256": entry["proposal_sha256"],
        "proposal_sha256": entry["proposal_sha256"],
        "source_proposal_sha256": binding["source_proposal_sha256"],
        "source_critic_record_id": binding["source_critic_record_id"],
        "source_critic_record_sha256": binding["source_critic_record_sha256"],
        "source_fit_evidence_sha256": binding["source_fit_evidence_sha256"],
        "source_output_sha256": binding["source_output_sha256"],
        "source_judge_id": binding["source_judge_id"],
        "source_judge_version": binding["source_judge_version"],
        "source_prompt_sha256": binding["source_prompt_sha256"],
        "source_proposal_id": binding["source_proposal_id"],
        "critic_record_sha256": lc.critic_record_envelope_sha256(envelope),
        "source_binding": binding,
        "hash_domains": domains,
        "verifier_evidence": {"verifier_id": "test-verifier"},
    }
    entry["decision"]["evidence"] = copy.deepcopy(evidence)
    assert lc.validate_gate_ledger(bound) == bound
    # N3: unknown source_* evidence field is rejected (matches #490/#495).
    for unknown_key in ("source_unknown", "source_", "source_critic_unknown"):
        mutated = copy.deepcopy(bound)
        _accepted_entry(mutated)["decision"]["evidence"][unknown_key] = "x"
        assert _error_code(lc.validate_gate_ledger, mutated) == "unknown_evidence_field"
    # Known source evidence tamper is rejected against the critic source binding.
    tampered = copy.deepcopy(bound)
    tev = _accepted_entry(tampered)["decision"]["evidence"]
    tev["source_critic_record_sha256"] = "0" * 64
    assert _error_code(lc.validate_gate_ledger, tampered) == "decision_evidence_mismatch"
    tampered = copy.deepcopy(bound)
    _accepted_entry(tampered)["decision"]["evidence"]["source_binding"] = {
        **copy.deepcopy(binding),
        "source_proposal_id": "tampered",
    }
    assert _error_code(lc.validate_gate_ledger, tampered) == "decision_evidence_mismatch"
    tampered = copy.deepcopy(bound)
    _accepted_entry(tampered)["decision"]["evidence"]["hash_domains"] = {
        **domains,
        "gate_history_entry_sha256": "0" * 64,
    }
    assert _error_code(lc.validate_gate_ledger, tampered) == "decision_evidence_mismatch"
    # Every known evidence hash/flag is bound to the accepted entry/gate/critic.
    for tampered_field, tampered_value in (
        ("gate_sha256", "0" * 64),
        ("payload_sha256", "0" * 64),
        ("proposal_sha256", "0" * 64),
        ("critic_record_sha256", "0" * 64),
        ("gate_accepted", False),
    ):
        tampered = copy.deepcopy(bound)
        _accepted_entry(tampered)["decision"]["evidence"][tampered_field] = tampered_value
        assert _error_code(lc.validate_gate_ledger, tampered) == "decision_evidence_mismatch"
    # Direct #484-style critics have no source binding: source_* evidence must be
    # rejected, not accepted unbound (M1 review finding 3).
    direct = copy.deepcopy(ledger)
    _accepted_entry(direct)["decision"]["evidence"] = {"source_proposal_id": "proposal-1"}
    assert (
        _error_code(lc.validate_gate_ledger, direct) == "decision_evidence_source_binding_required"
    )
    direct = copy.deepcopy(ledger)
    _accepted_entry(direct)["decision"]["evidence"] = {
        "gate_accepted": True,
        "gate_sha256": lc._sha256_json(_accepted_entry(direct)["gate"]),
        "payload_sha256": _accepted_entry(direct)["proposal_sha256"],
        "proposal_sha256": _accepted_entry(direct)["proposal_sha256"],
        "critic_record_sha256": lc.critic_record_envelope_sha256(
            _accepted_entry(direct)["critic_record"]
        ),
    }
    assert lc.validate_gate_ledger(direct) == direct
    mutated = copy.deepcopy(direct)
    _accepted_entry(mutated)["decision"]["evidence"]["source_extra"] = "x"
    assert _error_code(lc.validate_gate_ledger, mutated) == "unknown_evidence_field"


def test_projection_requires_ledger_or_trusted_digest_and_rejects_resealed_omission() -> None:
    ledger = _golden_ledger()
    validated = lc.validate_gate_ledger(ledger)
    proj = lc.project_gate_ledger_for_target(
        validated, binary_sha256=HEX_A, contract_sha256=HEX_A, defect_class="cwe-121"
    )
    # No ledger/digest: fail closed; expected ledger hashes/revisions alone are not enough.
    assert (
        _error_code(lc.validate_target_scoped_gate_projection, proj)
        == "untrusted_projection_validation"
    )
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            proj,
            expected_ledger_revision=2,
            expected_ledger_sha256=proj["ledger_sha256"],
        )
        == "untrusted_projection_validation"
    )
    # Full projection digest is the only no-ledger trusted anchor. Selected-IDs +
    # omission-audit digests alone do NOT anchor selected_skill content or ledger
    # metadata and must fail closed.
    assert (
        lc.validate_target_scoped_gate_projection(
            proj, expected_projection_sha256=proj["projection_sha256"]
        )
        == proj
    )
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            proj,
            expected_selected_skill_ids_sha256=proj["selected_skill_ids_sha256"],
            expected_omission_audit_sha256=proj["omission_audit_sha256"],
        )
        == "untrusted_projection_validation"
    )
    # Modified selected-skill injectable content with unchanged IDs/omission audit
    # and recomputed projection/snapshot must fail under dual-digest mode, under an
    # old trusted full-projection digest, and with ledger recalc.
    content_tampered = copy.deepcopy(proj)
    content_tampered["selected_skills"][0]["behavior_change"] = "tampered-injectable-content"
    content_tampered["selected_skills"][0]["precondition"] = "tampered-precondition"
    _reseal_projection(content_tampered)
    assert content_tampered["selected_skill_ids_sha256"] == proj["selected_skill_ids_sha256"]
    assert content_tampered["omission_audit_sha256"] == proj["omission_audit_sha256"]
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            content_tampered,
            expected_selected_skill_ids_sha256=proj["selected_skill_ids_sha256"],
            expected_omission_audit_sha256=proj["omission_audit_sha256"],
        )
        == "untrusted_projection_validation"
    )
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            content_tampered,
            expected_projection_sha256=proj["projection_sha256"],
            expected_selected_skill_ids_sha256=proj["selected_skill_ids_sha256"],
            expected_omission_audit_sha256=proj["omission_audit_sha256"],
        )
        == "projection_sha256_mismatch"
    )
    assert (
        _error_code(lc.validate_target_scoped_gate_projection, content_tampered, ledger=validated)
        == "projection_mismatch"
    )
    # Forged ledger metadata (sha/revision) under dual-digest path must fail.
    metadata_tampered = copy.deepcopy(proj)
    metadata_tampered["ledger_sha256"] = "0" * 64
    metadata_tampered["ledger_revision"] = proj["ledger_revision"] + 1
    _reseal_projection(metadata_tampered)
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            metadata_tampered,
            expected_selected_skill_ids_sha256=proj["selected_skill_ids_sha256"],
            expected_omission_audit_sha256=proj["omission_audit_sha256"],
        )
        == "untrusted_projection_validation"
    )
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            metadata_tampered,
            expected_projection_sha256=proj["projection_sha256"],
        )
        == "projection_sha256_mismatch"
    )
    # Unknown top-level projection keys are rejected even with recomputed self-hash.
    extra_key = copy.deepcopy(proj)
    extra_key["z_extra_field"] = "x"
    _reseal_projection(extra_key)
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            extra_key,
            expected_projection_sha256=extra_key["projection_sha256"],
        )
        == "invalid_projection"
    )
    # Resealed projection dropping selected skills/audit: self-consistent but untrusted/tampered.
    resealed = copy.deepcopy(proj)
    resealed["selected_skills"] = []
    resealed["selected_skill_ids"] = []
    resealed["selected_skill_ids_sha256"] = lc._selected_ids_sha256([])
    resealed["audit"] = {"selected_count": 0, "non_selected_count": 0, "non_selected_skills": []}
    resealed["omission_audit_sha256"] = lc._sha256_json(resealed["audit"])
    resealed["snapshot_binding"] = {
        "ledger_sha256": resealed["ledger_sha256"],
        "ledger_revision": resealed["ledger_revision"],
        "selected_skill_ids_sha256": resealed["selected_skill_ids_sha256"],
        "omission_audit_sha256": resealed["omission_audit_sha256"],
        "filter_policy_version": resealed["filter_policy_version"],
        "target_sha256": resealed["target_sha256"],
    }
    resealed["projection_sha256"] = lc._sha256_json(lc._projection_body(resealed))
    assert (
        _error_code(lc.validate_target_scoped_gate_projection, resealed)
        == "untrusted_projection_validation"
    )
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            resealed,
            expected_ledger_revision=2,
            expected_ledger_sha256=proj["ledger_sha256"],
        )
        == "untrusted_projection_validation"
    )
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            resealed,
            expected_projection_sha256=proj["projection_sha256"],
        )
        == "projection_sha256_mismatch"
    )
    assert (
        _error_code(
            lc.validate_target_scoped_gate_projection,
            resealed,
            expected_selected_skill_ids_sha256=proj["selected_skill_ids_sha256"],
            expected_omission_audit_sha256=proj["omission_audit_sha256"],
        )
        == "projection_selected_ids_sha256_mismatch"
    )
    assert (
        _error_code(lc.validate_target_scoped_gate_projection, resealed, ledger=validated)
        == "projection_mismatch"
    )


# --- M1 F4/A9 conformance: unscoped history + projection hidden/sealed leakage ---


def _reseal_projection(proj: dict) -> dict:
    proj["selected_skill_ids_sha256"] = lc._selected_ids_sha256(proj["selected_skill_ids"])
    proj["omission_audit_sha256"] = lc._sha256_json(proj["audit"])
    proj["snapshot_binding"] = {
        "ledger_sha256": proj["ledger_sha256"],
        "ledger_revision": proj["ledger_revision"],
        "selected_skill_ids_sha256": proj["selected_skill_ids_sha256"],
        "omission_audit_sha256": proj["omission_audit_sha256"],
        "filter_policy_version": proj["filter_policy_version"],
        "target_sha256": proj["target_sha256"],
    }
    proj["projection_sha256"] = lc._sha256_json(lc._projection_body(proj))
    return proj


def test_legacy_unscoped_history_stays_valid_and_audited_not_selected() -> None:
    # M1 F4: historical unscoped active/retired records stay in full canonical
    # history (no backfill), are never selected, and appear in omission audit.
    legacy = copy.deepcopy(_golden_ledger())
    active_b = next(s for s in legacy["active_skills"] if s["id"] == "skill-b")
    active_b.pop("binary_sha256")
    active_b.pop("contract_sha256")
    validated = lc.validate_gate_ledger(legacy)
    v_b = next(s for s in validated["active_skills"] if s["id"] == "skill-b")
    assert "binary_sha256" not in v_b and "contract_sha256" not in v_b  # no backfill
    proj_a = lc.project_gate_ledger_for_target(
        validated, binary_sha256=HEX_A, contract_sha256=HEX_A, defect_class="cwe-121"
    )
    assert proj_a["selected_skill_ids"] == ["skill-a"]
    assert proj_a["audit"]["selected_count"] == 1
    assert proj_a["audit"]["non_selected_count"] == 1
    assert proj_a["audit"]["non_selected_skills"] == [
        {
            "skill_id": "skill-b",
            "defect_class": v_b["defect_class"],
            "filter_reason": "unscoped_history",
        }
    ]
    assert proj_a["omission_audit_sha256"] == lc._sha256_json(proj_a["audit"])
    assert proj_a["snapshot_binding"]["omission_audit_sha256"] == proj_a["omission_audit_sha256"]
    assert lc.validate_target_scoped_gate_projection(proj_a, ledger=legacy) == proj_a
    assert (
        lc.validate_target_scoped_gate_projection(
            proj_a, expected_projection_sha256=proj_a["projection_sha256"]
        )
        == proj_a
    )
    # Even a target matching skill-b's defect class cannot select unscoped history.
    proj_b = lc.project_gate_ledger_for_target(
        validated, binary_sha256=HEX_B, contract_sha256=HEX_B, defect_class=v_b["defect_class"]
    )
    assert proj_b["selected_skill_ids"] == []
    assert proj_b["audit"]["non_selected_count"] == 2
    reasons = {
        row["skill_id"]: row["filter_reason"] for row in proj_b["audit"]["non_selected_skills"]
    }
    assert reasons["skill-b"] == "unscoped_history"
    assert lc.validate_target_scoped_gate_projection(proj_b, ledger=legacy) == proj_b
    # Unscoped retired history is audited too; scoped retired history behavior is unchanged.
    retire = copy.deepcopy(_golden_ledger("se03_ledger_reject_accept_retire.json"))
    retired_b = next(s for s in retire["retired_skills"] if s["id"] == "skill-b")
    retired_b.pop("binary_sha256")
    retired_b.pop("contract_sha256")
    validated_retire = lc.validate_gate_ledger(retire)
    proj_retire = lc.project_gate_ledger_for_target(
        validated_retire, binary_sha256=HEX_A, contract_sha256=HEX_A, defect_class="cwe-121"
    )
    assert proj_retire["selected_skill_ids"] == ["skill-a"]
    assert proj_retire["audit"]["non_selected_skills"] == [
        {
            "skill_id": "skill-b",
            "defect_class": retired_b["defect_class"],
            "filter_reason": "unscoped_history",
        }
    ]
    assert lc.validate_target_scoped_gate_projection(proj_retire, ledger=retire) == proj_retire
    # Partial scope is still malformed, not historical unscoped.
    partial = copy.deepcopy(_golden_ledger())
    partial["active_skills"][0].pop("contract_sha256")
    assert _error_code(lc.validate_gate_ledger, partial) == "legacy_unscoped_skill"


def test_projection_rejects_hidden_or_sealed_truth_leakage() -> None:
    ledger = _golden_ledger()
    proj = lc.project_gate_ledger_for_target(
        lc.validate_gate_ledger(ledger),
        binary_sha256=HEX_A,
        contract_sha256=HEX_A,
        defect_class="cwe-121",
    )
    # Hidden/sealed keys or flags in the projection must fail closed even when
    # projection_sha256 / audit digests are resealed.
    for mutate in (
        lambda p: p.__setitem__("hidden_truth_injected", "x"),
        lambda p: p.__setitem__("sealed_truth", True),
        lambda p: p["audit"].__setitem__("oracle_candidate", "x"),
        lambda p: p["audit"].__setitem__("hidden_truth_included", True),
    ):
        bad = _reseal_projection(copy.deepcopy(proj))
        mutate(bad)
        _reseal_projection(bad)
        assert (
            _error_code(lc.validate_target_scoped_gate_projection, bad, ledger=ledger)
            == "hidden_truth_forbidden"
        )
        assert (
            _error_code(
                lc.validate_target_scoped_gate_projection,
                bad,
                expected_projection_sha256=bad["projection_sha256"],
            )
            == "hidden_truth_forbidden"
        )
    # The unscoped-history audit row must not carry scope fields (no backfill).
    legacy = copy.deepcopy(_golden_ledger())
    legacy["active_skills"][1].pop("binary_sha256")
    legacy["active_skills"][1].pop("contract_sha256")
    legacy_proj = lc.project_gate_ledger_for_target(
        lc.validate_gate_ledger(legacy),
        binary_sha256=HEX_A,
        contract_sha256=HEX_A,
        defect_class="cwe-121",
    )
    bad_row = copy.deepcopy(legacy_proj)
    row = bad_row["audit"]["non_selected_skills"][0]
    row["binary_sha256"] = HEX_A
    row["contract_sha256"] = HEX_A
    _reseal_projection(bad_row)
    assert (
        _error_code(lc.validate_target_scoped_gate_projection, bad_row, ledger=legacy)
        == "invalid_projection"
    )
