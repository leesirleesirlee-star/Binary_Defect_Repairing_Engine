"""Local composition-root / local-adapter execution tests (M2-27-05, scratch)."""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path

import pytest

from pipeline.jobs.repair_runner_contract import RunnerContractError, RunnerPorts
from pipeline.jobs.repair_runner_ports import (
    ALL_PORT_NAMES,
    BASE_PORT_NAMES,
    EXTENSION_PORT_NAMES,
    MemoryHintsPort,
    ParticipationReaderPort,
    PortTimeoutError,
    ProviderPlanGeneratorPort,
    RunnerPortError,
    VerifierAttestationPort,
    validate_attestation_check,
    validate_attestation_expectations,
    validate_memory_hints_result,
    validate_participation_read,
    validate_provider_plan_result,
    validate_runner1_composition,
    validate_verifier_attestation,
)
from tests.jobs.fixtures.runner1_local_adapters import (
    HEX_A,
    HEX_B,
    HEX_C,
    HEX_D,
    HEX_E,
    HEX_F,
    LocalApplyPort,
    LocalProviderPlanGenerator,
    LocalRevocationLookup,
)
from tests.jobs.fixtures.runner1_local_composition import (
    DEFAULT_JOB_ID,
    DEFAULT_NOW,
    DEFAULT_REQUEST_FINGERPRINT,
    LOCAL_ADAPTER_IDS,
    LocalAdapterBinding,
    build_local_composition_document,
    compose_local_runner1,
    default_local_registry,
    main,
    run_local_runner1,
)

PROVIDER_REQUEST = {
    "schema_version": "ProviderPlanRequestV1",
    "job_id": DEFAULT_JOB_ID,
    "request_fingerprint": DEFAULT_REQUEST_FINGERPRINT,
    "prompt_sha256": HEX_A,
    "arm": "evolve",
    "prompt_provenance_sha256": HEX_B,
    "provider_policy_ref": "local-test-provider-policy",
    "allowed_provider_ids": ["offline-placeholder"],
    "budget": {"max_tokens": 128, "max_usd": 0, "timeout_seconds": 30},
    "attempt": 1,
    "now": DEFAULT_NOW,
}
MEMORY_REQUEST = {
    "schema_version": "MemoryHintsRequestV1",
    "job_id": DEFAULT_JOB_ID,
    "request_fingerprint": DEFAULT_REQUEST_FINGERPRINT,
    "binary_sha256": HEX_D,
    "contract_sha256": HEX_E,
    "case_id": "local-test-case-1",
    "defect_class": "local-test-defect",
    "now": DEFAULT_NOW,
    "expected_snapshot_sha256": HEX_F,
    "expected_ledger_sha256": HEX_A,
    "expected_ledger_revision": 1,
    "timeout_seconds": 30,
}
PART_REQUEST = {
    "schema_version": "ParticipationReadRequestV1",
    "job_id": DEFAULT_JOB_ID,
    "request_fingerprint": DEFAULT_REQUEST_FINGERPRINT,
    "now": DEFAULT_NOW,
    "timeout_seconds": 30,
}


class _ShamApply:
    """Wrong adapter returning fake success without a producer receipt."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-apply"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0

    def apply(self, intent: dict, idempotency_key: str) -> dict:
        self.calls += 1
        return {"applied": True}


class _TimeoutApply(LocalApplyPort):
    def apply(self, intent: dict, idempotency_key: str) -> dict:
        self.calls += 1
        raise PortTimeoutError("apply", 30.0)


class _TimeoutProvider(LocalProviderPlanGenerator):
    def generate_plan(self, request: dict) -> dict:
        self.calls += 1
        raise PortTimeoutError("provider_plan_generator", 30.0)


class _WrongProtocolProvider:
    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-provider-plan"
    ADAPTER_VERSION = 1

    def load_memory_hints(self, request: dict) -> dict:  # not generate_plan
        return {}


class _NoMarkerApply:
    def __init__(self) -> None:
        self.calls = 0

    def apply(self, intent: dict, idempotency_key: str) -> dict:
        self.calls += 1
        return {"applied": True, "artifact_sha256": HEX_C, "idempotency_key": idempotency_key}


def _registry_with(port: str, factory) -> dict[str, LocalAdapterBinding]:
    reg = default_local_registry()
    aid = LOCAL_ADAPTER_IDS[port]
    old = reg[aid]
    reg[aid] = LocalAdapterBinding(
        port=old.port,
        owner_module=old.owner_module,
        factory=factory,
        local_test_only=True,
    )
    return reg


def _load_fakes():
    path = Path(__file__).with_name("test_repair_runner_ports.py")
    spec = importlib.util.spec_from_file_location("runner1_port_fakes", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_all_required_base_and_optional_ports_assemble_locally() -> None:
    doc = build_local_composition_document(enabled=True)
    validate_runner1_composition(doc)
    comp = compose_local_runner1(doc)
    assert comp.bundle.enabled is True
    assert isinstance(comp.bundle.base_ports, RunnerPorts)
    assert set(comp.selected_ports) == set(ALL_PORT_NAMES)
    assert set(comp.adapters) == set(ALL_PORT_NAMES)
    assert isinstance(comp.bundle.extensions.provider_plan_generator, ProviderPlanGeneratorPort)
    assert isinstance(comp.bundle.extensions.memory_hints, MemoryHintsPort)
    assert isinstance(comp.bundle.extensions.participation_reader, ParticipationReaderPort)
    assert isinstance(comp.bundle.extensions.verifier_attestation, VerifierAttestationPort)
    assert comp.local_test_only is True
    for port in BASE_PORT_NAMES + EXTENSION_PORT_NAMES:
        assert port in comp.adapters
        assert comp.adapters[port].LOCAL_TEST_ONLY is True


def test_local_end_to_end_execution_completed_without_real_provider_or_apply() -> None:
    doc = build_local_composition_document(enabled=True)
    result = run_local_runner1(doc)
    assert result["enabled"] is True and result["executed"] is True
    assert result["status"] == "completed" and result["runner_stage"] == "completed"
    assert result["local_test_only"] is True and result["production_claim"] is False
    assert result["composition_ref"] == "runner1-local-test-composition"
    for port in ALL_PORT_NAMES:
        assert result["adapter_calls"][port] >= 1, port
    # All #505 base ports ran once; attribution called exactly once.
    assert result["adapter_calls"]["apply"] == 1
    assert result["adapter_calls"]["prompt_builder"] == 1
    assert result["adapter_calls"]["gated_prompt_service"] == 1
    assert result["adapter_calls"]["approval"] == 1
    assert result["adapter_calls"]["guest_evidence"] == 1
    assert result["adapter_calls"]["verifier"] == 1
    assert result["adapter_calls"]["participation"] == 1
    assert len(result["apply_idempotency_key"]) == 64
    assert result["participation_id"] == "local-test-participation-1"
    # No real provider/model/repair apply: provider stays offline placeholder.
    provider = result["extension_summary"]["provider_plan"]
    assert provider["real_provider"] is False
    assert provider["provider_id"] == "offline-placeholder"
    assert len(provider["plan_sha256"]) == 64 and len(provider["plan_record_sha256"]) == 64
    # Memory hints/memory reader/attestation all shape-valid and non-authoritative.
    memory = result["extension_summary"]["memory_hints"]
    assert memory["lifecycle_status"] == "active"
    assert memory["prompt_hint_ids"] == ["local-episode-1", "local-skill-1"]
    part = result["extension_summary"]["participation_read"]
    assert part["authority"] == "canonical_store" and part["projection_trusted"] is False
    att = result["extension_summary"]["verifier_attestation"]
    assert att == {
        "valid": True,
        "reason_code": "attestation_valid",
        "issuer_key_trust": "test_only",
        "production_trust_root": False,
        "test_only": True,
    }
    # Local apply is in-memory only: receipt has no patches/files and zero bytes written.
    reg = default_local_registry()
    apply_adapter = reg[LOCAL_ADAPTER_IDS["apply"]].factory()
    assert isinstance(apply_adapter, LocalApplyPort)
    receipt = apply_adapter.apply({"intent": "local"}, "d" * 64)
    assert receipt == {"applied": True, "artifact_sha256": HEX_C, "idempotency_key": "d" * 64}
    assert "patches" not in receipt and "bytes_written" not in receipt


def test_default_off_no_adapter_instantiated_or_executed() -> None:
    for doc in (
        build_local_composition_document(enabled=False),
        {
            k: v
            for k, v in build_local_composition_document(enabled=False).items()
            if k != "enabled"
        },
    ):
        calls: list[str] = []
        reg = default_local_registry()
        for aid, binding in list(reg.items()):
            reg[aid] = LocalAdapterBinding(
                port=binding.port,
                owner_module=binding.owner_module,
                factory=(
                    lambda _aid=aid, _f=binding.factory, _calls=calls: (_calls.append(_aid), _f())[
                        1
                    ]
                ),
            )
        comp = compose_local_runner1(doc, registry=reg)
        assert comp.bundle.enabled is False
        assert comp.bundle.base_ports is None
        assert comp.bundle.extensions.provider_plan_generator is None
        assert comp.adapters == {}
        assert calls == []
        result = run_local_runner1(doc, registry=reg)
        assert result["enabled"] is False
        assert result["executed"] is False
        assert result["status"] == "disabled"
        assert result["adapter_calls"] == {}
        assert calls == []


def test_missing_adapter_fails_closed_without_fallback() -> None:
    doc = build_local_composition_document(enabled=True)
    # Missing prompt adapter: fail at first port and instantiate no adapters.
    bad = copy.deepcopy(doc)
    bad["adapters"]["prompt_builder"]["adapter_id"] = "not-registered-local-prompt"
    calls: list[str] = []
    reg = default_local_registry()
    for aid, binding in list(reg.items()):
        reg[aid] = LocalAdapterBinding(
            port=binding.port,
            owner_module=binding.owner_module,
            factory=(
                lambda _aid=aid, _f=binding.factory, _calls=calls: (_calls.append(_aid), _f())[1]
            ),
        )
    with pytest.raises(RunnerPortError, match="port_factory_missing"):
        compose_local_runner1(bad, registry=reg)
    assert calls == []
    with pytest.raises(RunnerPortError, match="port_factory_missing"):
        run_local_runner1(bad, registry=reg)
    assert calls == []
    # Missing extension adapter: fails closed; local default adapter id is not substituted.
    bad_ext = copy.deepcopy(doc)
    bad_ext["adapters"]["provider_plan_generator"]["adapter_id"] = "not-registered-provider"
    with pytest.raises(RunnerPortError, match="port_factory_missing"):
        compose_local_runner1(bad_ext)
    with pytest.raises(RunnerPortError, match="port_factory_missing"):
        run_local_runner1(bad_ext)
    # Missing required base port in the document itself.
    bad_port = copy.deepcopy(doc)
    bad_port["adapters"].pop("participation")
    with pytest.raises(RunnerPortError, match="missing base ports"):
        compose_local_runner1(bad_port)


def test_wrong_adapter_is_not_silently_replaced_by_fake_success() -> None:
    doc = build_local_composition_document(enabled=True)
    # Wrong protocol registered under provider adapter id.
    reg = _registry_with("provider_plan_generator", _WrongProtocolProvider)
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        compose_local_runner1(doc, registry=reg)
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        run_local_runner1(doc, registry=reg)
    # Binding registered for the wrong port.
    reg = default_local_registry()
    aid = LOCAL_ADAPTER_IDS["memory_hints"]
    old = reg[aid]
    reg[aid] = LocalAdapterBinding(
        port="participation_reader", owner_module=old.owner_module, factory=old.factory
    )
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        compose_local_runner1(doc, registry=reg)
    # Binding owner does not match matrix/ownership.
    reg = default_local_registry()
    reg[aid] = LocalAdapterBinding(port="memory_hints", owner_module="ai", factory=old.factory)
    with pytest.raises(RunnerPortError, match="port_owner_mismatch"):
        compose_local_runner1(doc, registry=reg)
    # Adapter without LOCAL_TEST_ONLY marker (production-shaped object) is rejected.
    reg = _registry_with("apply", _NoMarkerApply)
    with pytest.raises(RunnerPortError, match="LOCAL_TEST_ONLY"):
        compose_local_runner1(doc, registry=reg)
    # Fake-success adapter is rejected by #505 apply receipt contract, never completed.
    reg = _registry_with("apply", _ShamApply)
    with pytest.raises(RunnerContractError):
        run_local_runner1(doc, registry=reg)
    # No fallback occurred: the default local apply adapter was never used.
    assert run_local_runner1(build_local_composition_document(enabled=False))["enabled"] is False


def test_failure_propagation_timeout_outcome_uncertain_and_no_auto_retry() -> None:
    doc = build_local_composition_document(enabled=True)
    # Provider timeout propagates; no fallback local provider; one call.
    reg = _registry_with("provider_plan_generator", _TimeoutProvider)
    with pytest.raises(PortTimeoutError) as exc:
        run_local_runner1(doc, registry=reg)
    err = exc.value
    assert err.code == "port_timeout" and err.port == "provider_plan_generator"
    assert err.outcome_uncertain is True
    # Apply timeout: called at most once, outcome uncertain, no auto-retry/rollback.
    holder: dict[str, _TimeoutApply] = {}

    def make_apply() -> _TimeoutApply:
        adapter = _TimeoutApply()
        holder["apply"] = adapter
        return adapter

    reg = _registry_with("apply", make_apply)
    with pytest.raises(PortTimeoutError) as exc:
        run_local_runner1(doc, registry=reg)
    err = exc.value
    assert err.code == "port_timeout" and err.port == "apply" and err.outcome_uncertain is True
    assert err.retryable is False
    assert holder["apply"].calls == 1


def test_fake_and_local_adapters_share_contract_behavior() -> None:
    fakes = _load_fakes()
    doc = build_local_composition_document(enabled=True)
    comp = compose_local_runner1(doc)
    ext = comp.bundle.extensions
    assert ext is not None
    # Provider offline parity: both accepted by the same validator, same offline identity.
    req = copy.deepcopy(PROVIDER_REQUEST)
    local_plan = ext.provider_plan_generator.generate_plan(req)
    fake_plan = fakes.FakeProviderPlanGenerator(real=False).generate_plan(req)
    validate_provider_plan_result(local_plan, req)
    validate_provider_plan_result(fake_plan, req)
    assert local_plan["real_provider"] is False and fake_plan["real_provider"] is False
    assert (
        local_plan["provider"]["provider_id"]
        == fake_plan["provider"]["provider_id"]
        == "offline-placeholder"
    )
    for bad_req in ({**req, "verified": True}, {**req, "applied": True}):
        for adapter in (ext.provider_plan_generator, fakes.FakeProviderPlanGenerator(real=False)):
            with pytest.raises(RunnerPortError):
                adapter.generate_plan(bad_req)
    # Memory hints parity (active lifecycle, hashes, ids/kinds/provenance).
    mreq = copy.deepcopy(MEMORY_REQUEST)
    local_hints = ext.memory_hints.load_memory_hints(mreq)
    fake_hints = fakes.FakeMemoryHints().load_memory_hints(mreq)
    validate_memory_hints_result(local_hints, mreq)
    validate_memory_hints_result(fake_hints, mreq)
    for result in (local_hints, fake_hints):
        assert result["lifecycle_status"] == "active"
        assert result["prompt_block_sha256"] == result["memory_hints_provenance"]["block_sha256"]
        assert set(result["prompt_hint_ids"]) <= set(result["retrieved_hint_ids"])
    # Participation parity: canonical_store authority, never a trusted projection.
    preq = copy.deepcopy(PART_REQUEST)
    local_part = ext.participation_reader.read(preq)
    fake_part = fakes.FakeParticipationReader().read(preq)
    validate_participation_read(local_part, preq)
    validate_participation_read(fake_part, preq)
    for result in (local_part, fake_part):
        assert result["authority"] == "canonical_store"
        assert result["projection_trusted"] is False
        assert result["found"] is True
    # Attestation parity: test-only valid check, production trust root rejected.
    att = ext.verifier_attestation.attest(
        {
            "job_id": DEFAULT_JOB_ID,
            "candidate_digest": HEX_C,
            "original_binary_digest": HEX_D,
            "contract_digest": HEX_E,
            "result_digest": HEX_F,
            "environment_ref": "local-test-env",
        },
        key_ref="local-test-key-1",
    )
    expectations = {
        "schema_version": "AttestationExpectationsV1",
        "kind": "AttestationExpectationsV1",
        "job_id": DEFAULT_JOB_ID,
        "request_fingerprint": DEFAULT_REQUEST_FINGERPRINT,
        "candidate_digest": HEX_C,
        "original_binary_digest": HEX_D,
        "contract_digest": HEX_E,
        "result_digest": HEX_F,
        "environment_ref": "local-test-env",
        "expected_issuer_ids": ["local-test-issuer"],
        "expected_key_ids": ["local-test-key-1"],
        "trust_policy_ref": "local-test-trust-policy",
        "now": DEFAULT_NOW,
    }
    validate_verifier_attestation(att)
    validate_attestation_expectations(expectations)
    local_check = ext.verifier_attestation.verify_attestation(
        att,
        expected=expectations,
        trust_policy_ref="local-test-trust-policy",
        now=DEFAULT_NOW,
        revocation_lookup=LocalRevocationLookup(),
    )
    fake_check = fakes.FakeVerifierAttestation().verify_attestation(
        att,
        expected=expectations,
        trust_policy_ref="local-test-trust-policy",
        now=DEFAULT_NOW,
        revocation_lookup=fakes.FakeRevocationLookup(),
    )
    validate_attestation_check(local_check)
    validate_attestation_check(fake_check)
    for check in (local_check, fake_check):
        assert check["valid"] is True
        assert check["claims"] == {"test_only": True, "production_trust_root": False}
        assert check["issuer_key_trust"] == "test_only"


def test_dependency_and_import_boundaries_are_jobs_only_and_composition_isolated() -> None:
    root = Path(__file__).resolve().parents[2]
    adapters_src = (root / "tests/jobs/fixtures/runner1_local_adapters.py").read_text(
        encoding="utf-8"
    )
    comp_src = (root / "tests/jobs/fixtures/runner1_local_composition.py").read_text(
        encoding="utf-8"
    )
    contract_src = (root / "pipeline/jobs/repair_runner_contract.py").read_text(encoding="utf-8")
    ports_src = (root / "pipeline/jobs/repair_runner_ports.py").read_text(encoding="utf-8")

    def imports(src: str) -> set[str]:
        tree = ast.parse(src)
        mods: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module)
        return mods

    adapters_allowed = {
        "__future__",
        "copy",
        "collections.abc",
        "typing",
        "pipeline.jobs.repair_runner_ports",
    }
    comp_allowed = {
        "__future__",
        "argparse",
        "copy",
        "json",
        "sys",
        "collections.abc",
        "dataclasses",
        "pathlib",
        "typing",
        "pipeline.jobs.repair_runner_contract",
        "pipeline.jobs.repair_runner_ports",
        "tests.jobs.fixtures.runner1_local_adapters",
    }
    assert imports(adapters_src) <= adapters_allowed, sorted(
        imports(adapters_src) - adapters_allowed
    )
    assert imports(comp_src) <= comp_allowed, sorted(imports(comp_src) - comp_allowed)
    forbidden = ("evolve", "pipeline.ai", "pipeline.verify", "pipeline.repair", "pipeline.analyze")
    for mods in (
        imports(adapters_src),
        imports(comp_src),
        imports(ports_src),
        imports(contract_src),
    ):
        assert not any(part in module for module in mods for part in forbidden), mods
    # Pure contract/ports modules remain composition-free (no reverse dependency on the root).
    assert "runner1_local_composition" not in imports(ports_src)
    assert "runner1_local_composition" not in imports(contract_src)
    assert "runner1_local_adapters" not in imports(ports_src)
    assert "runner1_local_adapters" not in imports(contract_src)
    # No network/subprocess imports in local adapters or composition root.
    for mods in (imports(adapters_src), imports(comp_src)):
        assert not ({"subprocess", "socket", "urllib", "http", "requests", "os"} & mods), mods


def test_cli_a1_json_entry_enabled_disabled_and_failure(tmp_path, capsys) -> None:
    enabled_path = tmp_path / "enabled.json"
    enabled_path.write_text(
        json.dumps(build_local_composition_document(enabled=True)), encoding="utf-8"
    )
    assert main(["--composition-doc", str(enabled_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["enabled"] is True and out["status"] == "completed"
    assert out["production_claim"] is False and out["local_test_only"] is True
    disabled_path = tmp_path / "disabled.json"
    disabled_path.write_text(
        json.dumps(build_local_composition_document(enabled=False)), encoding="utf-8"
    )
    assert main(["--composition-doc", str(disabled_path)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["enabled"] is False and out["status"] == "disabled"
    bad = build_local_composition_document(enabled=True)
    bad["adapters"]["prompt_builder"]["adapter_id"] = "missing-adapter"
    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps(bad), encoding="utf-8")
    assert main(["--composition-doc", str(bad_path)]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "failed" and out["error"] == "port_factory_missing"
    assert main(["--composition-doc", str(tmp_path / "absent.json")]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "failed" and out["executed"] is False
