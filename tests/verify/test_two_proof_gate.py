"""WS3 two-proof gate adversarial tests (verify side, no ELF execution).

Covers positive verified emission and contract context validation plus missing
proofs, single-proof attempts, hash/binding mutations, candidate substitution,
tampered frozen artifacts, forged manifests/compliance records, self-report
trust, invalid oracle attribution, guest attestation trust failures, verifier
failures, budget exhaustion, unsupported checks, signing, legacy isolation and
canonical verdict-record mutation detection.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.verify import two_proof_gate as gate
from schemas import outcome_semantics as osem
from tests.verify import attestation_fixture as att_fixture
from tests.verify import two_proof_fixtures as fx

ROOT = Path(__file__).resolve().parents[2]


def _eval(world: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    kwargs = fx.base_gate_kwargs(world, **overrides)
    return gate.evaluate_two_proof_gate(**kwargs)


def _validation_context(
    world: dict[str, Any],
    result: dict[str, Any],
    *,
    frozen_context: dict[str, Any] | None = None,
    binary_bytes: bytes | None = None,
    contract_bytes: bytes | None = None,
) -> dict[str, Any] | None:
    frozen = frozen_context if frozen_context is not None else world["frozen_context"]
    return gate._build_validation_context(
        frozen_context={**frozen, "contract": world["contract"]},
        context_doc=world["context"],
        outcome=result["outcome"],
        record_sha=result["verdict_record_sha256"],
        bundle=result["evidence_bundle"],
        bundle_sha=result["outcome"]["bindings"].get("verification_evidence_bundle_sha256"),
        oracle_record=result["oracle_validation_record"],
        binary_bytes=world["original"] if binary_bytes is None else binary_bytes,
        contract_bytes=world["contract_bytes"] if contract_bytes is None else contract_bytes,
    )


def _assert_never_verified(result: dict[str, Any]) -> None:
    assert result["claim_status"] != "verified"
    outcome = result["outcome"]
    assert outcome["claim"]["status"] != "verified"
    assert outcome["claim"]["verification_label"] is None
    assert outcome["claim"]["verified_scope"] is None
    assert "both_proofs_passed" not in outcome["claim"]["reason_codes"]
    assert osem.validate_outcome_semantics(outcome) == []
    assert gate.validate_verifier_verdict_record(result["verdict_record"], outcome) == []
    assert gate.validate_two_proof_outcome(outcome, verdict_record=result["verdict_record"]) == []


# ---------------------------------------------------------------------------
# Positive verified path and contract validation
# ---------------------------------------------------------------------------


def test_verified_world_emits_contract_valid_signed_outcome_and_record(
    tmp_path: Path,
) -> None:
    world = fx.build_world(tmp_path)
    result = _eval(world)
    assert result["claim_status"] == "verified"
    assert result["verification_status"] == "passed"
    outcome = result["outcome"]
    assert osem.validate_outcome_semantics(outcome) == []
    claim = outcome["claim"]
    assert claim["writer"] == "verify"
    assert claim["signed_by_verify"] is True
    assert gate._is_sha(claim["verdict_record_sha256"])
    assert claim["verification_label"] == "BINARY_REPAIR_VERIFIED"
    scope = claim["verified_scope"]
    assert scope["scope_label"] == "VERIFIED within declared scope"
    assert scope["verification_profiles"] == ["behaviour", "compliance"]
    assert scope["required_checks"] == ["exit_code", "signal", "timeout"]
    assert "stdout_bytes" in scope["not_checked"]
    assert "stderr_bytes" in scope["not_checked"]
    assert outcome["verification"]["proofs"]["behaviour"] == {
        "required": True,
        "status": "passed",
    }
    assert outcome["verification"]["proofs"]["compliance"] == {
        "required": True,
        "status": "passed",
    }
    assert outcome["verification"]["oracle_validation_status"] == "valid"
    assert outcome["job"]["status"] == "completed"
    assert outcome["release"]["status"] == "not_requested"
    assert outcome["mapped_from"] is None
    bindings = outcome["bindings"]
    assert bindings["binary_sha256"] == world["binary_sha"]
    assert bindings["contract_sha256"] == world["contract_sha"]
    assert bindings["candidate_sha256"] == world["candidate_sha"]
    assert bindings["edit_manifest_sha256"] == world["manifest_sha"]
    assert bindings["strategy_sha256"] == world["strategy_sha"]
    assert bindings["oracle_validation_record_sha256"] == (world["oracle_validation_record_sha"])
    assert bindings["behaviour_proof_sha256"] is not None
    assert bindings["compliance_proof_sha256"] is not None
    assert bindings["verification_evidence_bundle_sha256"] is not None
    bundle = result["evidence_bundle"]
    assert bundle is not None
    assert osem.validate_verification_evidence_bundle_semantics(bundle, outcome=outcome) == []
    assert (
        osem.verification_evidence_bundle_sha256(bundle)
        == bindings["verification_evidence_bundle_sha256"]
    )
    record = result["verdict_record"]
    record_sha = result["verdict_record_sha256"]
    assert gate.verifier_verdict_record_sha256(record) == record_sha
    assert claim["verdict_record_sha256"] == record_sha
    assert gate.validate_verifier_verdict_record(record, outcome) == []
    assert gate.validate_verifier_verdict_record(record) == []
    assert record["claim"]["status"] == "verified"
    assert record["claim"]["writer"] == "verify"
    assert record["claim"]["signed_by_verify"] is True
    assert "verdict_record_sha256" not in record["claim"]
    assert record["bindings"]["verification_evidence_bundle_sha256"] is None
    assert record["guest_attestation_sha256"] is not None
    assert result["failed"] == []
    context = _validation_context(world, result)
    assert context is not None
    assert osem.validate_outcome_against_context(outcome, context) == []
    assert gate.validate_two_proof_outcome(outcome, context=context, verdict_record=record) == []
    assert result["contract_validation"] == {
        "outcome_semantics_valid": True,
        "against_context_valid": True,
    }


def test_gate_reads_artifacts_from_cas_when_bytes_are_omitted(tmp_path: Path) -> None:
    world = fx.build_world(tmp_path)
    frozen = copy.deepcopy(world["frozen_context"])
    for key in ("binary_bytes", "contract_bytes", "strategy_bytes"):
        frozen.pop(key, None)
    kwargs = fx.base_gate_kwargs(world, frozen_context=frozen)
    result = gate.evaluate_two_proof_gate(**kwargs)
    assert result["claim_status"] == "verified"
    assert result["outcome"]["bindings"]["binary_sha256"] == world["binary_sha"]


# ---------------------------------------------------------------------------
# Missing / single proof
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    (
        "behaviour",
        "compliance",
        "expected_behaviour",
        "expected_compliance",
        "expected_verification",
        "expected_reason",
    ),
    [
        (None, "keep", "not_run", "passed", "uncertain", "behaviour_missing"),
        ("keep", None, "passed", "not_run", "uncertain", "compliance_missing"),
        (None, None, "not_run", "not_run", "not_run", "behaviour_missing"),
    ],
)
def test_missing_proof_never_verifies_and_reports_not_run(
    tmp_path: Path,
    behaviour: str | None,
    compliance: str | None,
    expected_behaviour: str,
    expected_compliance: str,
    expected_verification: str,
    expected_reason: str,
) -> None:
    world = fx.build_world(tmp_path)
    overrides: dict[str, Any] = {}
    if behaviour is None:
        overrides["behaviour_proof_bytes"] = None
    if compliance is None:
        overrides["compliance_record_bytes"] = None
    result = _eval(world, **overrides)
    _assert_never_verified(result)
    outcome = result["outcome"]
    assert outcome["claim"]["status"] == "unverified"
    assert outcome["verification"]["status"] == expected_verification
    assert outcome["verification"]["proofs"]["behaviour"]["status"] == expected_behaviour
    assert outcome["verification"]["proofs"]["compliance"]["status"] == expected_compliance
    assert expected_reason in outcome["claim"]["reason_codes"]
    if expected_behaviour == "not_run":
        assert outcome["bindings"]["behaviour_proof_sha256"] is None
    if expected_compliance == "not_run":
        assert outcome["bindings"]["compliance_proof_sha256"] is None
    context = _validation_context(world, result)
    assert osem.validate_outcome_against_context(outcome, context) == []


def test_single_proof_or_forged_verified_flag_cannot_become_verified(
    tmp_path: Path,
) -> None:
    world = fx.build_world(tmp_path)
    only_behaviour = _eval(world, compliance_record_bytes=None)
    _assert_never_verified(only_behaviour)
    assert only_behaviour["outcome"]["verification"]["proofs"]["compliance"]["status"] == "not_run"
    only_compliance = _eval(world, behaviour_proof_bytes=None)
    _assert_never_verified(only_compliance)
    assert only_compliance["outcome"]["verification"]["proofs"]["behaviour"]["status"] == "not_run"
    good = _eval(world)
    forged = copy.deepcopy(good["outcome"])
    forged["verification"]["proofs"]["behaviour"]["status"] = "not_run"
    forged["bindings"]["behaviour_proof_sha256"] = None
    errors = gate.validate_two_proof_outcome(forged, verdict_record=good["verdict_record"])
    assert errors
    assert any("proof_not_run_has_hash" in e or "verified_requires" in e for e in errors)


# ---------------------------------------------------------------------------
# Binding mutations and candidate substitution
# ---------------------------------------------------------------------------


def test_candidate_substitution_and_forged_manifest_never_verify(
    tmp_path: Path,
) -> None:
    world = fx.build_world(tmp_path)
    tampered = bytearray(world["candidate_bytes"])
    tampered[0x300] ^= 0x5A
    result = _eval(world, candidate_bytes=bytes(tampered))
    _assert_never_verified(result)
    assert result["claim_status"] == "unverified"
    assert "proof_binding_mismatch" in result["outcome"]["claim"]["reason_codes"]

    manifest = json.loads(world["manifest_bytes"].decode("utf-8"))
    manifest["candidate_sha256"] = hashlib.sha256(bytes(tampered)).hexdigest()
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    result2 = _eval(
        world,
        candidate_bytes=bytes(tampered),
        edit_manifest_bytes=manifest_bytes,
    )
    _assert_never_verified(result2)
    assert result2["claim_status"] == "unverified"

    manifest3 = json.loads(world["manifest_bytes"].decode("utf-8"))
    manifest3["verdict"] = "verified"
    manifest3["executed_on_host"] = True
    manifest3_bytes = (json.dumps(manifest3, indent=2, sort_keys=True) + "\n").encode("utf-8")
    result3 = _eval(world, edit_manifest_bytes=manifest3_bytes)
    _assert_never_verified(result3)
    assert result3["claim_status"] == "unverified"
    assert "proof_binding_mismatch" in result3["outcome"]["claim"]["reason_codes"]

    forged_record = copy.deepcopy(world["compliance_record"])
    forged_record["bindings"]["manifest_sha256"] = hashlib.sha256(manifest3_bytes).hexdigest()
    forged_record_bytes = (
        json.dumps(forged_record, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    result4 = _eval(
        world,
        edit_manifest_bytes=manifest3_bytes,
        compliance_record_bytes=forged_record_bytes,
    )
    _assert_never_verified(result4)
    assert result4["claim_status"] == "unverified"
    assert "proof_binding_mismatch" in result4["outcome"]["claim"]["reason_codes"]


@pytest.mark.parametrize(
    "field",
    [
        "context_sha256",
        "binary_sha256",
        "contract_sha256",
        "case_set_sha256",
        "strategy_sha256",
        "candidate_sha256",
    ],
)
def test_each_proof_binding_field_mutation_is_rejected(
    tmp_path: Path,
    field: str,
) -> None:
    world = fx.build_world(tmp_path)
    behaviour, _ = fx.make_behaviour_proof(world)
    for target in ("behaviour", "compliance"):
        if target == "behaviour":
            mutated = copy.deepcopy(behaviour)
            mutated["bindings"][field] = "0" * 64
            mutated_bytes = (json.dumps(mutated, indent=2, sort_keys=True) + "\n").encode("utf-8")
            result = _eval(
                world,
                behaviour_proof_bytes=mutated_bytes,
                guest_attestation=fx.make_attestation(world, behaviour),
            )
        else:
            mutated = copy.deepcopy(world["compliance_record"])
            mutated["bindings"][field] = "0" * 64
            mutated_bytes = (
                json.dumps(mutated, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
            ).encode("utf-8")
            result = _eval(world, compliance_record_bytes=mutated_bytes)
        _assert_never_verified(result)
        assert result["claim_status"] in ("unverified", "uncertain")
        assert any(
            item["id"]
            in (
                "behaviour_proof_structure_valid",
                "compliance_record_structure_valid",
                "compliance_record_matches_recomputation",
            )
            and not item["passed"]
            for item in result["checks"]
        ), (field, target, result["checks"])


def test_guest_binding_fields_mutation_is_rejected(tmp_path: Path) -> None:
    world = fx.build_world(tmp_path)
    behaviour, _ = fx.make_behaviour_proof(world)
    for field in (
        "guest_record_sha256",
        "environment_sha256",
        "case_plan_sha256",
        "runner_script_sha256",
        "original_observations_sha256",
        "candidate_observations_sha256",
    ):
        mutated = copy.deepcopy(behaviour)
        mutated["bindings"][field] = "0" * 64
        mutated_bytes = (json.dumps(mutated, indent=2, sort_keys=True) + "\n").encode("utf-8")
        result = _eval(world, behaviour_proof_bytes=mutated_bytes)
        _assert_never_verified(result)
        assert result["claim_status"] in ("unverified", "uncertain")


def test_self_reporting_proof_and_check_weakening_are_rejected(tmp_path: Path) -> None:
    world = fx.build_world(tmp_path)
    weak, _ = fx.make_behaviour_proof(world)
    for item in weak["checks"]:
        if item["id"] == "guest_environment_attested":
            item["passed"] = False
    weak["failed"] = []
    weak_bytes = (json.dumps(weak, indent=2, sort_keys=True) + "\n").encode("utf-8")
    result = _eval(
        world,
        behaviour_proof_bytes=weak_bytes,
        guest_attestation=fx.make_attestation(world, weak),
    )
    _assert_never_verified(result)
    assert "proof_binding_mismatch" in result["outcome"]["claim"]["reason_codes"]

    missing, _ = fx.make_behaviour_proof(world, missing_proof_checks=True)
    missing_bytes = (json.dumps(missing, indent=2, sort_keys=True) + "\n").encode("utf-8")
    result2 = _eval(
        world,
        behaviour_proof_bytes=missing_bytes,
        guest_attestation=fx.make_attestation(world, missing),
    )
    _assert_never_verified(result2)

    contradiction, contradiction_bytes = fx.make_behaviour_proof(
        world, status="passed", candidate_exit_override={world["case_ids"][-1]: 9}
    )
    result3 = _eval(
        world,
        behaviour_proof_bytes=contradiction_bytes,
        guest_attestation=fx.make_attestation(world, contradiction),
    )
    _assert_never_verified(result3)


# ---------------------------------------------------------------------------
# Tampered frozen artifacts
# ---------------------------------------------------------------------------


def test_modified_contract_cases_strategy_and_original_never_verify(
    tmp_path: Path,
) -> None:
    world = fx.build_world(tmp_path)
    bad_contract = world["contract_bytes"] + b" "
    result_contract = _eval(
        world,
        frozen_context={
            **world["frozen_context"],
            "contract_bytes": bad_contract,
        },
    )
    _assert_never_verified(result_contract)
    assert "artifact_binding_mismatch" in result_contract["outcome"]["claim"]["reason_codes"]

    bad_binary = bytearray(world["original"])
    bad_binary[0x300] ^= 1
    result_binary = _eval(
        world,
        frozen_context={
            **world["frozen_context"],
            "binary_bytes": bytes(bad_binary),
        },
    )
    _assert_never_verified(result_binary)
    assert "artifact_binding_mismatch" in result_binary["outcome"]["claim"]["reason_codes"]

    result_strategy = _eval(
        world,
        frozen_context={
            **world["frozen_context"],
            "strategy_bytes": world["frozen_context"]["strategy_bytes"] + b" ",
        },
    )
    _assert_never_verified(result_strategy)
    assert "artifact_binding_mismatch" in result_strategy["outcome"]["claim"]["reason_codes"]

    bad_case_set = copy.deepcopy(world["frozen_context"]["case_set"])
    bad_case_set["cases"][0]["expected_candidate"]["termination"]["exit_code"] = 7
    result_case = _eval(
        world,
        frozen_context={
            **world["frozen_context"],
            "case_set": bad_case_set,
        },
    )
    _assert_never_verified(result_case)
    assert result_case["claim_status"] in ("unverified", "uncertain")

    bad_draft = copy.deepcopy(world["frozen_context"]["requirements_draft"])
    bad_draft["review"]["status"] = "rejected"
    result_draft = _eval(
        world,
        frozen_context={
            **world["frozen_context"],
            "requirements_draft": bad_draft,
        },
    )
    _assert_never_verified(result_draft)
    assert result_draft["claim_status"] in ("unverified", "uncertain")

    bad_freeze = copy.deepcopy(world["frozen_context"]["contract_freeze"])
    bad_freeze["contract_sha256"] = "0" * 64
    result_freeze = _eval(
        world,
        frozen_context={
            **world["frozen_context"],
            "contract_freeze": bad_freeze,
        },
    )
    _assert_never_verified(result_freeze)
    assert result_freeze["claim_status"] in ("unverified", "uncertain")

    bad_context = copy.deepcopy(world["context"])
    bad_context["provenance"]["job_request_fingerprint"] = "8" * 64
    result_context = gate.evaluate_two_proof_gate(
        **{**fx.base_gate_kwargs(world), "context": bad_context},
    )
    _assert_never_verified(result_context)
    assert result_context["claim_status"] in ("unverified", "uncertain")


def test_malformed_context_raises_input_error(tmp_path: Path) -> None:
    world = fx.build_world(tmp_path)
    bad = copy.deepcopy(world["context"])
    bad.pop("contract")
    with pytest.raises(gate.TwoProofGateInputError):
        gate.evaluate_two_proof_gate(**{**fx.base_gate_kwargs(world), "context": bad})


# ---------------------------------------------------------------------------
# Attestation trust failures
# ---------------------------------------------------------------------------


def test_guest_attestation_failures_never_verify(tmp_path: Path) -> None:
    world = fx.build_world(tmp_path)
    behaviour, behaviour_bytes = fx.make_behaviour_proof(world)

    def run_att(attestation: Any, **extra: Any) -> dict[str, Any]:
        return _eval(
            world,
            behaviour_proof_bytes=behaviour_bytes,
            guest_attestation=attestation,
            **extra,
        )

    base_att = fx.make_attestation(world, behaviour)
    cases: list[tuple[str, Any, dict[str, Any]]] = [
        ("missing", None, {}),
        ("forged_auth", fx.make_attestation(world, behaviour, authentication="forged"), {}),
    ]
    wrong_image = copy.deepcopy(base_att)
    wrong_image["environment"]["image_digest"] = "sha256:" + "99" * 32
    wrong_image["guest_backend"]["image_digest"] = "sha256:" + "99" * 32
    cases.append(("wrong_image", wrong_image, {}))
    wrong_runner = copy.deepcopy(base_att)
    wrong_runner["environment"]["runner_version"] = "evil-runner"
    wrong_runner["guest_backend"]["runner_version"] = "evil-runner"
    cases.append(("wrong_runner", wrong_runner, {}))
    reused = copy.deepcopy(base_att)
    reused["sessions"]["candidate"]["snapshot_id"] = reused["sessions"]["original"]["snapshot_id"]
    cases.append(("snapshot_reused", reused, {}))
    no_teardown = copy.deepcopy(base_att)
    no_teardown["sessions"]["original"]["teardown"] = {"confirmed": False}
    cases.append(("teardown_unconfirmed", no_teardown, {}))
    wrong_binding = copy.deepcopy(base_att)
    wrong_binding["bindings"]["candidate_sha256"] = "0" * 64
    cases.append(("wrong_candidate_binding", wrong_binding, {}))
    cases.append(
        (
            "level_not_allowed",
            fx.make_attestation(world, behaviour),
            {"allowed_attestation_levels": ("signed_runner_claim",)},
        )
    )
    cases.append(("stale_created", base_att, {"now": "2026-12-16T18:00:00Z"}))
    expired = copy.deepcopy(base_att)
    expired["expires_at"] = "2026-12-16T13:00:00Z"
    cases.append(("expired", expired, {}))

    for label, attestation, extra in cases:
        result = run_att(attestation, **extra)
        _assert_never_verified(result)
        assert result["claim_status"] == "uncertain", (label, result["reason_codes"])
        assert result["verification_status"] == "uncertain", label
        assert "guest_attestation_untrusted" in result["outcome"]["claim"]["reason_codes"], label
        assert any(
            check_id in result["failed"]
            for check_id in (
                "guest_attestation_present",
                "guest_attestation_structure_valid",
                "guest_attestation_validator_trusted",
                "behaviour_proof_attestation_trusted",
            )
        ), label
        context = _validation_context(world, result)
        assert osem.validate_outcome_against_context(result["outcome"], context) == [], label


def _real_attestation(
    world: dict[str, Any],
    *,
    key: bytes = b"k" * 32,
    key_id: str = "orchestrator-key",
    created_at: str | None = None,
    environment_overrides: dict[str, Any] | None = None,
    backend_overrides: dict[str, Any] | None = None,
    session_overrides: dict[str, Any] | None = None,
    isolation_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    environment = dict(fx.EXPECTED_ENVIRONMENT)
    if environment_overrides:
        environment.update(environment_overrides)
    bindings = {
        "context_sha256": world["context_sha"],
        "binary_sha256": world["binary_sha"],
        "candidate_sha256": world["candidate_sha"],
        "case_plan_sha256": fx.PROOF_CASE_PLAN_SHA,
        "runner_script_sha256": fx.PROOF_RUNNER_SCRIPT_SHA,
        "input_manifest_sha256": dict(fx.PROOF_INPUT_MANIFEST_SHA),
        "input_manifest_file_sha256": {
            "original": "3" * 64,
            "candidate": "4" * 64,
        },
        "environment_sha256": fx.PROOF_ENVIRONMENT_SHA,
        "observations_sha256": {
            "original": fx.PROOF_ORIGINAL_OBS_SHA,
            "candidate": fx.PROOF_CANDIDATE_OBS_SHA,
        },
    }
    return att_fixture.production_attestation(
        bindings=bindings,
        environment=environment,
        key=key,
        key_id=key_id,
        created_at=created_at,
        backend_overrides=backend_overrides,
        session_overrides=session_overrides,
        isolation_overrides=isolation_overrides,
    )


def test_attestation_validator_hook_fails_closed_and_uses_resolved_validator(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = fx.build_world(tmp_path)
    now_z = att_fixture.utc_now_z()
    attestation = _real_attestation(world, created_at=now_z)
    behaviour, behaviour_bytes = fx.make_behaviour_proof(world, attestation=attestation)

    # The real guest.attestation module is present on the combined branch:
    # the production hook resolves to a real validator (not None) using the
    # shared verify key policy and fails closed when key/attestation is bad.
    validator = gate.resolve_production_attestation_validator(
        key=b"k" * 32,
        expected_key_id="orchestrator-key",
    )
    assert validator is not None
    result = _eval(
        world,
        behaviour_proof_bytes=behaviour_bytes,
        guest_attestation=attestation,
        attestation_validator=None,
        attestation_verification_key=b"k" * 32,
        attestation_expected_key_id="orchestrator-key",
        now=now_z,
    )
    assert result["claim_status"] == "verified"

    # Missing trusted key => resolved validator exists but fails closed.
    monkeypatch.delenv("BDRE_GUEST_ATTESTATION_KEY", raising=False)
    monkeypatch.delenv("BDRE_GUEST_ATTESTATION_KEY_ID", raising=False)
    no_key = _eval(
        world,
        behaviour_proof_bytes=behaviour_bytes,
        guest_attestation=attestation,
        attestation_validator=None,
        attestation_verification_key=None,
        now=now_z,
    )
    _assert_never_verified(no_key)
    assert no_key["claim_status"] == "uncertain"
    assert "guest_attestation_validator_trusted" in no_key["failed"]
    assert "guest_attestation_untrusted" in no_key["outcome"]["claim"]["reason_codes"]

    # Wrong key => HMAC validation fails closed (validator is not None).
    wrong_key = _eval(
        world,
        behaviour_proof_bytes=behaviour_bytes,
        guest_attestation=attestation,
        attestation_validator=None,
        attestation_verification_key=b"z" * 32,
        attestation_expected_key_id="orchestrator-key",
        now=now_z,
    )
    _assert_never_verified(wrong_key)
    assert wrong_key["claim_status"] == "uncertain"
    assert "guest_attestation_untrusted" in wrong_key["outcome"]["claim"]["reason_codes"]

    # Explicit caller-provided validator still wins over the production hook.
    calls: list[bytes] = []

    def fake_validator(
        att: Any, *, bindings: dict[str, Any], expected: dict[str, Any]
    ) -> dict[str, Any]:
        calls.append(att["bindings"]["context_sha256"].encode())
        return {
            "trusted": True,
            "attestation_level": att["attestation_level"],
            "attestation_sha256": gate.guest_attestation_sha256(att),
            "reason_codes": [],
            "errors": [],
        }

    monkeypatch.setattr(
        gate,
        "resolve_production_attestation_validator",
        lambda **kwargs: fake_validator,
    )
    result2 = _eval(
        world,
        behaviour_proof_bytes=behaviour_bytes,
        guest_attestation=attestation,
        attestation_validator=None,
        now=now_z,
    )
    assert result2["claim_status"] == "verified"
    assert calls

    monkeypatch.setattr(
        gate,
        "resolve_production_attestation_validator",
        lambda **kwargs: (
            lambda att, *, bindings, expected: {
                "trusted": False,
                "reason_codes": ["guest_attestation_untrusted"],
                "errors": ["hmac mismatch"],
            }
        ),
    )
    result3 = _eval(
        world,
        behaviour_proof_bytes=behaviour_bytes,
        guest_attestation=attestation,
        attestation_validator=None,
        now=now_z,
    )
    _assert_never_verified(result3)
    assert "guest_attestation_untrusted" in result3["outcome"]["claim"]["reason_codes"]


def test_production_resolver_uses_guest_attestation_when_present(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    world = fx.build_world(tmp_path)
    key = b"k" * 32
    key_id = "orchestrator-key"
    now_z = att_fixture.utc_now_z()
    attestation = _real_attestation(world, key=key, key_id=key_id, created_at=now_z)
    _, behaviour_bytes = fx.make_behaviour_proof(world, attestation=attestation)
    monkeypatch.setenv("BDRE_GUEST_ATTESTATION_KEY", "hex:" + key.hex())
    monkeypatch.setenv("BDRE_GUEST_ATTESTATION_KEY_ID", key_id)
    validator = gate.resolve_production_attestation_validator()
    assert validator is not None
    result = _eval(
        world,
        behaviour_proof_bytes=behaviour_bytes,
        guest_attestation=attestation,
        attestation_validator=None,
        attestation_verification_key=None,
        attestation_expected_key_id=None,
        now=now_z,
    )
    assert result["claim_status"] == "verified"

    # Wrong key material in env => fail closed / uncertain.
    monkeypatch.setenv("BDRE_GUEST_ATTESTATION_KEY", "hex:" + (b"w" * 32).hex())
    result2 = _eval(
        world,
        behaviour_proof_bytes=behaviour_bytes,
        guest_attestation=attestation,
        attestation_validator=None,
        attestation_verification_key=None,
        attestation_expected_key_id=None,
        now=now_z,
    )
    _assert_never_verified(result2)
    assert result2["claim_status"] == "uncertain"
    assert "guest_attestation_untrusted" in result2["outcome"]["claim"]["reason_codes"]

    # Forged signature (correct key id, corrupted MAC) => fail closed.
    monkeypatch.setenv("BDRE_GUEST_ATTESTATION_KEY", "hex:" + key.hex())
    forged = copy.deepcopy(attestation)
    forged["authentication"]["value"] = "0" * 64
    _, forged_bytes = fx.make_behaviour_proof(world, attestation=forged)
    result3 = _eval(
        world,
        behaviour_proof_bytes=forged_bytes,
        guest_attestation=forged,
        attestation_validator=None,
        attestation_verification_key=None,
        attestation_expected_key_id=None,
        now=now_z,
    )
    _assert_never_verified(result3)
    assert result3["claim_status"] == "uncertain"
    assert "guest_attestation_untrusted" in result3["outcome"]["claim"]["reason_codes"]


# ---------------------------------------------------------------------------
# Forged compliance record / forged self-report
# ---------------------------------------------------------------------------


def test_forged_compliance_record_and_recomputed_failure_attribution(
    tmp_path: Path,
) -> None:
    world = fx.build_world(tmp_path)
    forged = copy.deepcopy(world["compliance_record"])
    forged["checks"][0]["evidence"] = "forged evidence"
    forged_bytes = (json.dumps(forged, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    result = _eval(world, compliance_record_bytes=forged_bytes)
    _assert_never_verified(result)
    assert result["claim_status"] == "unverified"
    assert result["outcome"]["verification"]["proofs"]["compliance"]["status"] == ("uncertain")

    tampered = bytearray(world["candidate_bytes"])
    tampered[0x300] ^= 0x5A
    tampered_sha = hashlib.sha256(bytes(tampered)).hexdigest()
    manifest = json.loads(world["manifest_bytes"].decode("utf-8"))
    manifest["candidate_sha256"] = tampered_sha
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    recomputed = fx.refresh_compliance(
        world,
        candidate_bytes=bytes(tampered),
        manifest_bytes=manifest_bytes,
    )
    assert recomputed["compliance_record"]["status"] == "failed"
    variant = dict(world)
    variant["candidate_sha"] = tampered_sha
    variant["manifest_sha"] = hashlib.sha256(manifest_bytes).hexdigest()
    variant["candidate_bytes"] = bytes(tampered)
    variant["manifest_bytes"] = manifest_bytes
    behaviour, behaviour_bytes = fx.make_behaviour_proof(variant)
    attestation = fx.make_attestation(variant, behaviour)

    forged_passed = copy.deepcopy(recomputed["compliance_record"])
    forged_passed["status"] = "passed"
    forged_passed["compliant"] = True
    forged_passed["failed"] = []
    for item in forged_passed["checks"]:
        item["passed"] = True
    forged_passed_bytes = (
        json.dumps(forged_passed, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    result_forged = _eval(
        world,
        candidate_bytes=bytes(tampered),
        edit_manifest_bytes=manifest_bytes,
        compliance_record_bytes=forged_passed_bytes,
        behaviour_proof_bytes=behaviour_bytes,
        guest_attestation=attestation,
    )
    _assert_never_verified(result_forged)
    assert result_forged["claim_status"] == "unverified"

    result_failed = _eval(
        world,
        candidate_bytes=bytes(tampered),
        edit_manifest_bytes=manifest_bytes,
        compliance_record_bytes=recomputed["compliance_bytes"],
        behaviour_proof_bytes=behaviour_bytes,
        guest_attestation=attestation,
    )
    assert result_failed["claim_status"] == "rejected"
    assert result_failed["verification_status"] == "failed"
    assert "compliance_failed" in result_failed["outcome"]["claim"]["reason_codes"]
    assert osem.validate_outcome_semantics(result_failed["outcome"]) == []
    context = _validation_context(world, result_failed)
    assert osem.validate_outcome_against_context(result_failed["outcome"], context) == []


# ---------------------------------------------------------------------------
# Oracle invalid / original mismatch
# ---------------------------------------------------------------------------


def test_invalid_oracle_or_original_mismatch_is_needs_requirements_oracle_invalid(
    tmp_path: Path,
) -> None:
    world = fx.build_world(tmp_path)
    frozen = copy.deepcopy(world["frozen_context"])
    frozen["original_observation"]["cases"][0]["exit_code"] = 9
    result = _eval(world, frozen_context=frozen)
    _assert_never_verified(result)
    outcome = result["outcome"]
    assert outcome["claim"]["status"] == "needs_requirements"
    assert outcome["verification"]["status"] == "not_run"
    assert outcome["verification"]["oracle_validation_status"] == "invalid"
    assert "oracle_invalid" in outcome["claim"]["reason_codes"]
    assert "oracle_original_mismatch" in outcome["claim"]["reason_codes"]
    for kind in ("behaviour", "compliance", "backend_specific"):
        assert outcome["verification"]["proofs"][kind]["status"] == "not_run"
    assert outcome["bindings"]["behaviour_proof_sha256"] is None
    assert outcome["bindings"]["compliance_proof_sha256"] is None
    assert outcome["bindings"]["oracle_validation_record_sha256"] is not None
    assert "oracle_validation_record_matches_recomputation" in result["failed"]
    context = _validation_context(world, result, frozen_context=frozen)
    assert osem.validate_outcome_against_context(outcome, context) == []

    failed_proof, failed_bytes = fx.make_behaviour_proof(
        world,
        status="failed",
        candidate_exit_override={world["case_ids"][-1]: 9},
    )
    result2 = _eval(
        world,
        frozen_context=frozen,
        behaviour_proof_bytes=failed_bytes,
        guest_attestation=fx.make_attestation(world, failed_proof),
    )
    _assert_never_verified(result2)
    assert result2["outcome"]["claim"]["status"] == "needs_requirements"
    assert "oracle_invalid" in result2["outcome"]["claim"]["reason_codes"]


# ---------------------------------------------------------------------------
# Verifier / infrastructure failure and budget
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error_code",
    [
        "verifier_crash",
        "infrastructure_failure",
        "guest_unavailable",
    ],
)
def test_verifier_or_infrastructure_failure_is_uncertain(
    tmp_path: Path,
    error_code: str,
) -> None:
    world = fx.build_world(tmp_path)
    result = _eval(world, verifier_error=error_code)
    _assert_never_verified(result)
    outcome = result["outcome"]
    assert result["claim_status"] == "uncertain"
    assert result["verification_status"] == "uncertain"
    assert error_code in outcome["claim"]["reason_codes"]
    assert outcome["job"]["status"] == "failed"
    assert outcome["job"]["lifecycle_state"] == "failed"
    context = _validation_context(world, result)
    assert osem.validate_outcome_against_context(outcome, context) == []


@pytest.mark.parametrize(
    "budget",
    [
        None,
        "repair_budget_exhausted",
        "verification_budget_exhausted",
    ],
)
def test_budget_exhaustion_is_budget_exhausted_not_verified(
    tmp_path: Path,
    budget: str | None,
) -> None:
    world = fx.build_world(tmp_path)
    extra: dict[str, Any] = {"budget_exhausted": True}
    if budget is not None:
        extra["budget_reason"] = budget
    result = _eval(world, **extra)
    _assert_never_verified(result)
    outcome = result["outcome"]
    assert outcome["claim"]["status"] == "budget_exhausted"
    assert outcome["verification"]["status"] == "not_run"
    assert outcome["verification"]["proofs"]["behaviour"]["status"] == "not_run"
    assert outcome["verification"]["proofs"]["compliance"]["status"] == "not_run"
    assert outcome["bindings"]["behaviour_proof_sha256"] is None
    assert outcome["bindings"]["compliance_proof_sha256"] is None
    expected = budget or "budget_exhausted"
    assert expected in outcome["claim"]["reason_codes"]
    context = _validation_context(world, result)
    assert osem.validate_outcome_against_context(outcome, context) == []


@pytest.mark.parametrize(
    "label,reasons,expected_claim,expected_reason",
    [
        (
            "cleanup_failure",
            ["guest_error: cleanup_unconfirmed", "guest_cleanup_unconfirmed"],
            "uncertain",
            "infrastructure_failure",
        ),
        (
            "attestation_untrusted",
            ["guest_attestation_untrusted", "attestation: authentication.signature_invalid"],
            "uncertain",
            "guest_attestation_untrusted",
        ),
        (
            "backend_unavailable",
            ["guest_backend_unavailable: no backend"],
            "uncertain",
            "guest_unavailable",
        ),
        (
            "input_invalid",
            ["input_invalid: candidate hash mismatch"],
            "unverified",
            "input_integrity_failed",
        ),
    ],
)
def test_behaviour_not_run_attribution_maps_through_outcome_v2(
    tmp_path: Path,
    label: str,
    reasons: list[str],
    expected_claim: str,
    expected_reason: str,
) -> None:
    world = fx.build_world(tmp_path)
    record, _ = fx.make_behaviour_proof(world)
    record = copy.deepcopy(record)
    record["status"] = "not_run"
    record["reasons"] = list(reasons)
    for item in record["checks"]:
        if item["id"] == "guest_execution_completed":
            item["passed"] = False
            item["evidence"] = "failure"
    record["failed"] = ["guest_execution_completed"]
    proof_bytes = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    result = _eval(
        world,
        behaviour_proof_bytes=proof_bytes,
        guest_attestation=fx.make_attestation(world),
    )
    _assert_never_verified(result)
    assert result["claim_status"] == expected_claim, (label, result["reason_codes"])
    assert result["claim_status"] != "rejected", label
    assert result["verification_status"] in ("uncertain", "not_run"), label
    assert expected_reason in result["outcome"]["claim"]["reason_codes"], label
    assert "behaviour_failed" not in result["outcome"]["claim"]["reason_codes"], label
    outcome = result["outcome"]
    assert osem.validate_outcome_semantics(outcome) == []
    context = _validation_context(world, result)
    assert osem.validate_outcome_against_context(outcome, context) == []


def test_unattested_behaviour_proof_never_verifies_generic(
    tmp_path: Path,
) -> None:
    world = fx.build_world(tmp_path)
    record, _ = fx.make_behaviour_proof(world)
    record = copy.deepcopy(record)
    # Simulate a legacy/non-attesting test-double proof: hashes match but no
    # authenticated GuestAttestationV1 is bound into the proof.
    record["bindings"]["attestation_sha256"] = None
    record["bindings"]["attestation_level"] = None
    record["bindings"]["backend_id"] = None
    record["scope"]["attestation"] = {
        "required": False,
        "verified": False,
        "mode": "test_double_unattested",
        "attestation_level": None,
        "attestation_sha256": None,
        "hardware_remote_attestation": False,
        "full_security_proof": False,
    }
    proof_bytes = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    result = _eval(world, behaviour_proof_bytes=proof_bytes, guest_attestation=None)
    _assert_never_verified(result)
    assert result["claim_status"] == "uncertain"
    assert "behaviour_failed" not in result["outcome"]["claim"]["reason_codes"]


# ---------------------------------------------------------------------------
# Trusted proof failure vs untrusted / mismatched failure
# ---------------------------------------------------------------------------


def test_trusted_behaviour_failure_is_rejected_but_untrusted_attestation_is_not(
    tmp_path: Path,
) -> None:
    world = fx.build_world(tmp_path)
    failed_record, failed_bytes = fx.make_behaviour_proof(
        world,
        status="failed",
        candidate_exit_override={world["case_ids"][-1]: 9},
    )
    trusted = _eval(
        world,
        behaviour_proof_bytes=failed_bytes,
        guest_attestation=fx.make_attestation(world, failed_record),
    )
    assert trusted["claim_status"] == "rejected"
    assert trusted["verification_status"] == "failed"
    outcome = trusted["outcome"]
    assert outcome["claim"]["reason_codes"] == ["candidate_generated", "behaviour_failed"]
    assert outcome["verification"]["proofs"]["behaviour"]["status"] == "failed"
    assert outcome["verification"]["proofs"]["compliance"]["status"] == "passed"
    assert osem.validate_outcome_semantics(outcome) == []
    context = _validation_context(world, trusted)
    assert osem.validate_outcome_against_context(outcome, context) == []

    untrusted = _eval(
        world,
        behaviour_proof_bytes=failed_bytes,
        guest_attestation=fx.make_attestation(
            world,
            failed_record,
            authentication="forged",
        ),
    )
    _assert_never_verified(untrusted)
    assert untrusted["claim_status"] == "uncertain"
    assert untrusted["verification_status"] == "uncertain"
    assert "behaviour_failed" not in untrusted["outcome"]["claim"]["reason_codes"]

    bad_binding = copy.deepcopy(failed_record)
    bad_binding["bindings"]["candidate_sha256"] = "0" * 64
    bad_binding_bytes = (json.dumps(bad_binding, indent=2, sort_keys=True) + "\n").encode("utf-8")
    mismatched = _eval(
        world,
        behaviour_proof_bytes=bad_binding_bytes,
        guest_attestation=fx.make_attestation(world, failed_record),
    )
    _assert_never_verified(mismatched)
    assert mismatched["claim_status"] in ("unverified", "uncertain")
    assert "behaviour_failed" not in mismatched["outcome"]["claim"]["reason_codes"]


def test_unsupported_compliance_proof_yields_unsupported(tmp_path: Path) -> None:
    world = fx.build_world(tmp_path)
    manifest = json.loads(world["manifest_bytes"].decode("utf-8"))
    manifest["patch_size"] = 6
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    recomputed = fx.refresh_compliance(world, manifest_bytes=manifest_bytes)
    assert recomputed["compliance_record"]["status"] == "unsupported"
    result = _eval(
        world,
        edit_manifest_bytes=manifest_bytes,
        compliance_record_bytes=recomputed["compliance_bytes"],
    )
    _assert_never_verified(result)
    outcome = result["outcome"]
    assert outcome["claim"]["status"] == "unsupported"
    assert outcome["verification"]["status"] == "unsupported"
    assert outcome["verification"]["proofs"]["compliance"]["status"] == "unsupported"
    assert "compliance_unsupported" in outcome["claim"]["reason_codes"]
    context = _validation_context(world, result)
    assert osem.validate_outcome_against_context(outcome, context) == []


# ---------------------------------------------------------------------------
# Signing hook and verdict record validation
# ---------------------------------------------------------------------------


def _valid_signer(payload: bytes, *, record_sha256: str) -> dict[str, Any]:
    return {
        "signer": "test-verifier-signer",
        "key_id": "verify-key-1",
        "signing_purpose": "verification",
        "algorithm": "Ed25519",
        "signature_sha256": hashlib.sha256(payload).hexdigest(),
        "signed_record_sha256": record_sha256,
    }


def test_signing_hook_and_signature_validation(tmp_path: Path) -> None:
    world = fx.build_world(tmp_path)
    signed = _eval(world, signer=_valid_signer, require_signature=True)
    assert signed["claim_status"] == "verified"
    assert signed["signature"]["signing_purpose"] == "verification"
    assert signed["signature"]["key_id"] == "verify-key-1"
    outcome = signed["outcome"]
    record = signed["verdict_record"]

    def verify_sig(payload: bytes, signature: dict[str, Any]) -> dict[str, Any]:
        ok = signature.get("signature_sha256") == hashlib.sha256(payload).hexdigest()
        return {"valid": ok}

    assert (
        gate.validate_two_proof_outcome(
            outcome,
            verdict_record=record,
            signature=signed["signature"],
            signature_verifier=verify_sig,
            require_signature=True,
        )
        == []
    )
    bad_sig = copy.deepcopy(signed["signature"])
    bad_sig["signature_sha256"] = "0" * 64
    assert gate.validate_two_proof_outcome(
        outcome,
        verdict_record=record,
        signature=bad_sig,
        signature_verifier=verify_sig,
    )
    release_sig = copy.deepcopy(signed["signature"])
    release_sig["signing_purpose"] = "release"
    errors = gate.validate_two_proof_outcome(
        outcome,
        verdict_record=record,
        signature=release_sig,
    )
    assert "signature_purpose_not_verification" in errors
    assert "verification_signature_missing" in gate.validate_two_proof_outcome(
        outcome,
        verdict_record=record,
        require_signature=True,
    )

    missing = _eval(world, require_signature=True)
    _assert_never_verified(missing)
    assert missing["claim_status"] == "unverified"
    assert missing["verification_status"] == "passed"
    assert "claim_not_signed_by_verify" in missing["outcome"]["claim"]["reason_codes"]

    bad_signer = _eval(
        world,
        signer=lambda payload, *, record_sha256: {
            "signer": "x",
            "key_id": "k",
            "signing_purpose": "release",
            "algorithm": "Ed25519",
            "signature_sha256": "a" * 64,
            "signed_record_sha256": record_sha256,
        },
    )
    _assert_never_verified(bad_signer)
    assert bad_signer["claim_status"] == "unverified"
    assert "claim_not_signed_by_verify" in bad_signer["outcome"]["claim"]["reason_codes"]

    def raising_signer(payload: bytes, *, record_sha256: str) -> dict[str, Any]:
        raise RuntimeError("signing service unavailable")

    failed_signer = _eval(world, signer=raising_signer)
    _assert_never_verified(failed_signer)
    assert failed_signer["claim_status"] == "unverified"
    assert failed_signer["signature"] is None


# ---------------------------------------------------------------------------
# Record / outcome mutation tests (weakened binding and verifier checks)
# ---------------------------------------------------------------------------


def test_outcome_and_verdict_record_mutations_are_detected(tmp_path: Path) -> None:
    world = fx.build_world(tmp_path)
    result = _eval(world)
    outcome = result["outcome"]
    record = result["verdict_record"]
    context = _validation_context(world, result)

    def assert_invalid(mutated_outcome: dict[str, Any]) -> list[str]:
        errors = gate.validate_two_proof_outcome(
            mutated_outcome,
            context=context,
            verdict_record=record,
        )
        assert errors
        return errors

    jobs = copy.deepcopy(outcome)
    jobs["claim"]["writer"] = "jobs"
    jobs["claim"]["signed_by_verify"] = False
    errors = gate.validate_two_proof_outcome(
        jobs,
        context=context,
        verdict_record=record,
        allow_jobs_aggregation=True,
    )
    assert "jobs_cannot_write_verified_claim" in errors
    assert gate.validate_two_proof_outcome(jobs, context=context, verdict_record=record)

    no_hash = copy.deepcopy(outcome)
    no_hash["claim"]["verdict_record_sha256"] = None
    errors = gate.validate_two_proof_outcome(
        no_hash,
        context=context,
        verdict_record=record,
    )
    assert "verified_requires_verdict_record_sha256" in errors
    errors = gate.validate_two_proof_outcome(
        copy.deepcopy(outcome),
        context=context,
    )
    assert "verified_requires_verdict_record" in errors

    dropped = copy.deepcopy(outcome)
    dropped["verification"]["proofs"]["behaviour"]["status"] = "not_run"
    dropped["bindings"]["behaviour_proof_sha256"] = None
    assert_invalid(dropped)
    failed = copy.deepcopy(outcome)
    failed["verification"]["proofs"]["compliance"]["status"] = "failed"
    assert_invalid(failed)

    for field in (
        "binary_sha256",
        "candidate_sha256",
        "contract_sha256",
        "behaviour_proof_sha256",
        "compliance_proof_sha256",
        "execution_case_set_sha256",
    ):
        mutated = copy.deepcopy(outcome)
        mutated["bindings"][field] = "0" * 64
        assert_invalid(mutated)
        mutated_record = copy.deepcopy(record)
        mutated_record["bindings"][field] = "0" * 64
        errors = gate.validate_verifier_verdict_record(mutated_record, outcome)
        assert errors

    scope_bad = copy.deepcopy(outcome)
    scope_bad["claim"]["verified_scope"]["required_checks"] = ["exit_code"]
    assert_invalid(scope_bad)
    oracle_bad = copy.deepcopy(outcome)
    oracle_bad["verification"]["oracle_validation_status"] = "invalid"
    assert_invalid(oracle_bad)
    reasons_bad = copy.deepcopy(outcome)
    reasons_bad["claim"]["reason_codes"] = [
        "candidate_generated",
        "both_proofs_passed",
        "behaviour_failed",
    ]
    assert_invalid(reasons_bad)

    for mutate in (
        lambda doc: doc["claim"].__setitem__("status", "unverified"),
        lambda doc: doc["bindings"].__setitem__("candidate_sha256", "0" * 64),
        lambda doc: doc.__setitem__("outcome_projection_sha256", "0" * 64),
        lambda doc: doc["verifier"].__setitem__("verifier_id", "someone-else"),
        lambda doc: doc["claim"].__setitem__("verdict_record_sha256", "0" * 64),
    ):
        bad_record = copy.deepcopy(record)
        mutate(bad_record)
        errors = gate.validate_verifier_verdict_record(bad_record, outcome)
        assert errors
        assert gate.validate_two_proof_outcome(outcome, verdict_record=bad_record)


def test_legacy_verdict_cannot_be_generic_verified(tmp_path: Path) -> None:
    verdict = json.loads(
        (ROOT / "schemas/examples/VerdictV1.example.json").read_text(encoding="utf-8")
    )
    mapped = gate.map_legacy_verdict_to_outcome_v2(
        verdict,
        job_id=fx.JOB_ID,
        request_fingerprint=fx.REQUEST_FINGERPRINT,
    )
    assert mapped["claim"]["status"] != "verified"
    assert mapped["claim"]["verification_label"] is None
    assert mapped["claim"]["verified_scope"] is None
    assert "legacy_result_not_generic_proof" in mapped["claim"]["reason_codes"]
    assert osem.validate_outcome_semantics(mapped) == []
    assert gate.validate_two_proof_outcome(mapped, allow_jobs_aggregation=True) == []
    assert gate.validate_two_proof_outcome(mapped)

    world = fx.build_world(tmp_path)
    legacy_bytes = json.dumps(verdict).encode("utf-8")
    result = _eval(world, behaviour_proof_bytes=legacy_bytes)
    _assert_never_verified(result)
    assert result["claim_status"] in ("unverified", "uncertain")

    forged = copy.deepcopy(mapped)
    forged["claim"]["status"] = "verified"
    forged["claim"]["verification_label"] = "BINARY_REPAIR_VERIFIED"
    forged["claim"]["verified_scope"] = {}
    errors = gate.validate_two_proof_outcome(forged, allow_jobs_aggregation=True)
    assert any("legacy_verdict_cannot_map_to_generic_verified" in e for e in errors)
    assert gate.validate_two_proof_outcome(forged)


# ---------------------------------------------------------------------------
# Import boundary
# ---------------------------------------------------------------------------


def test_gate_import_boundary_no_repair_ai_audit_or_benchmark_engine() -> None:
    source = Path(gate.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    for forbidden in ("pipeline.repair", "pipeline.ai", "pipeline.audit", "benchmark"):
        assert not any(
            name == forbidden or name.startswith(forbidden + ".") for name in imported
        ), (forbidden, imported)
    assert "pipeline.verify" in imported
    assert not any("repair" in name for name in imported if name.startswith("pipeline.repair"))
    for token in ("pipeline.repair", "pipeline.ai", "pipeline.audit", "benchmark/"):
        assert token not in source, token
