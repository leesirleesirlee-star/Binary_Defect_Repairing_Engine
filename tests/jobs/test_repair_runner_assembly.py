"""Pure Jobs assembly/registration boundary tests (M1-RUN-03, scratch)."""

from __future__ import annotations

import ast
import copy
import json
import os
import socket
import subprocess
import urllib.request
from pathlib import Path

import pytest

from pipeline.jobs.repair_runner_assembly import (
    AdapterRegistration,
    Runner1Assembly,
    assemble_runner1_ports,
)
from pipeline.jobs.repair_runner_ports import (
    ADAPTER_OWNER_MATRIX,
    ALL_PORT_NAMES,
    BASE_PORT_NAMES,
    RUNNER1_ADAPTER_PROTOCOL_VERSION,
    RunnerPortError,
    validate_runner1_composition,
)
from tests.jobs.fixtures.runner1_local_adapters import (
    LocalApprovalPort,
    LocalProviderPlanGenerator,
    LocalVerifierPort,
)
from tests.jobs.fixtures.runner1_local_composition import (
    LOCAL_ADAPTER_IDS,
    LocalAdapterBinding,
    build_local_composition_document,
    default_local_registry,
    run_local_runner1,
)

JOB_ID = "tsk_0123456789abcdef"
FP = "b" * 64
NOW = "2026-12-27T00:00:00Z"


class _InitFail:
    LOCAL_TEST_ONLY = True
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        raise RuntimeError("init failure")


class _BadVersionProvider(LocalProviderPlanGenerator):
    ADAPTER_VERSION = 2


class _MidFailVerifier(LocalVerifierPort):
    def verify(self, guest_evidence: dict) -> dict:
        self.calls += 1
        raise RunnerPortError("port_evidence_missing", "verifier failed mid-run")


def _prod_registry(reg: dict | None = None) -> dict[str, AdapterRegistration]:
    source = default_local_registry() if reg is None else reg
    out: dict[str, AdapterRegistration] = {}
    for aid, binding in source.items():
        if isinstance(binding, AdapterRegistration):
            out[aid] = binding
        elif isinstance(binding, LocalAdapterBinding):
            out[aid] = AdapterRegistration(
                port=binding.port,
                owner_module=binding.owner_module,
                factory=binding.factory,
                adapter_version=binding.adapter_version,
            )
        else:
            out[aid] = binding  # type: ignore[assignment]
    return out


def _reg_with(port: str, factory, **kwargs) -> dict[str, AdapterRegistration]:
    reg = default_local_registry()
    aid = LOCAL_ADAPTER_IDS[port]
    old = reg[aid]
    reg[aid] = LocalAdapterBinding(
        port=old.port,
        owner_module=old.owner_module,
        factory=factory,
        local_test_only=True,
        **kwargs,
    )
    return _prod_registry(reg)


def _tracking_registry(calls: list[str]) -> dict[str, AdapterRegistration]:
    reg = default_local_registry()
    for aid, binding in list(reg.items()):
        reg[aid] = LocalAdapterBinding(
            port=binding.port,
            owner_module=binding.owner_module,
            adapter_version=binding.adapter_version,
            factory=(
                lambda _aid=aid, _f=binding.factory, _calls=calls: (
                    _calls.append(_aid),
                    _f(),
                )[1]
            ),
        )
    return _prod_registry(reg)


def test_all_required_ports_missing() -> None:
    doc = build_local_composition_document(enabled=True)
    doc["adapters"] = {}
    with pytest.raises(RunnerPortError, match="missing base ports"):
        validate_runner1_composition(doc)
    with pytest.raises(RunnerPortError, match="missing base ports"):
        assemble_runner1_ports(doc, _prod_registry())
    with pytest.raises(RunnerPortError, match="port_factory_missing"):
        assemble_runner1_ports(build_local_composition_document(enabled=True), {})
    with pytest.raises(RunnerPortError, match="port_factories_required"):
        assemble_runner1_ports(build_local_composition_document(enabled=True), None)
    assert set(BASE_PORT_NAMES) <= set(ALL_PORT_NAMES)


def test_wrong_adapter_type() -> None:
    doc = build_local_composition_document(enabled=True)
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        assemble_runner1_ports(doc, _reg_with("prompt_builder", LocalApprovalPort))
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        assemble_runner1_ports(doc, _reg_with("memory_hints", LocalProviderPlanGenerator))
    bad = _prod_registry()
    bad[LOCAL_ADAPTER_IDS["apply"]] = "not-a-registration"  # type: ignore[assignment]
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        assemble_runner1_ports(doc, bad)


def test_duplicate_registration() -> None:
    doc = build_local_composition_document(enabled=True)
    doc["adapters"]["approval"]["adapter_id"] = doc["adapters"]["prompt_builder"]["adapter_id"]
    with pytest.raises(RunnerPortError, match="port_duplicate_adapter"):
        validate_runner1_composition(doc)
    with pytest.raises(RunnerPortError, match="port_duplicate_adapter"):
        assemble_runner1_ports(doc, _prod_registry())
    doc = build_local_composition_document(enabled=True)
    doc["adapters"]["provider_plan_generator"]["adapter_id"] = doc["adapters"]["verifier"][
        "adapter_id"
    ]
    with pytest.raises(RunnerPortError, match="port_duplicate_adapter"):
        assemble_runner1_ports(doc, _prod_registry())


def test_version_mismatch() -> None:
    doc = build_local_composition_document(enabled=True)
    assert RUNNER1_ADAPTER_PROTOCOL_VERSION == 1
    bad_doc = copy.deepcopy(doc)
    bad_doc["adapters"]["provider_plan_generator"]["adapter_version"] = 2
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
        assemble_runner1_ports(bad_doc, _prod_registry())
    good_doc = copy.deepcopy(doc)
    good_doc["adapters"]["provider_plan_generator"]["adapter_version"] = 1
    assembled = assemble_runner1_ports(good_doc, _prod_registry())
    assert assembled.enabled is True
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
        assemble_runner1_ports(
            doc,
            _reg_with(
                "apply",
                default_local_registry()[LOCAL_ADAPTER_IDS["apply"]].factory,
                adapter_version=2,
            ),
        )
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
        assemble_runner1_ports(doc, _reg_with("provider_plan_generator", _BadVersionProvider))


@pytest.mark.parametrize("bad_version", [True, 1.0])
def test_registration_version_strict_type_rejected_without_factory_calls(bad_version) -> None:
    doc = build_local_composition_document(enabled=True)
    doc["adapters"]["provider_plan_generator"]["adapter_version"] = 1
    calls: list[str] = []
    reg = _tracking_registry(calls)
    aid = LOCAL_ADAPTER_IDS["provider_plan_generator"]
    old = reg[aid]
    reg[aid] = AdapterRegistration(
        port=old.port,
        owner_module=old.owner_module,
        factory=old.factory,
        adapter_version=bad_version,
    )
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
        assemble_runner1_ports(doc, reg)
    assert calls == []


def test_registration_version_integer_one_positive_control() -> None:
    doc = build_local_composition_document(enabled=True)
    calls: list[str] = []
    reg = _tracking_registry(calls)
    aid = LOCAL_ADAPTER_IDS["provider_plan_generator"]
    old = reg[aid]
    reg[aid] = AdapterRegistration(
        port=old.port,
        owner_module=old.owner_module,
        factory=old.factory,
        adapter_version=1,
    )
    assembled = assemble_runner1_ports(doc, reg)
    assert assembled.enabled is True
    assert isinstance(assembled.adapters["provider_plan_generator"], LocalProviderPlanGenerator)
    assert aid in calls
    assert len(calls) == len(ALL_PORT_NAMES)


def test_init_failure() -> None:
    doc = build_local_composition_document(enabled=True)
    with pytest.raises(RunnerPortError, match="port_adapter_init_failed"):
        assemble_runner1_ports(doc, _reg_with("prompt_builder", _InitFail))

    def bad_factory() -> object:
        raise RunnerPortError("port_invalid_result", "bad init")

    with pytest.raises(RunnerPortError, match="port_adapter_init_failed"):
        assemble_runner1_ports(doc, _reg_with("apply", bad_factory))


def test_mid_failure() -> None:
    doc = build_local_composition_document(enabled=True)
    assembled = assemble_runner1_ports(doc, _reg_with("verifier", _MidFailVerifier))
    assert isinstance(assembled, Runner1Assembly)
    assert assembled.bundle.base_ports is not None
    with pytest.raises(RunnerPortError, match="port_evidence_missing"):
        assembled.bundle.base_ports.verifier.verify({"artifact": "g", "sha256": "c" * 64})
    # Failure propagates unchanged; no fallback to the default local verifier or success.
    with pytest.raises(RunnerPortError, match="port_evidence_missing"):
        run_local_runner1(
            doc,
            registry=_fixture_registry_with("verifier", _MidFailVerifier),
        )


def _fixture_registry_with(port: str, factory) -> dict[str, LocalAdapterBinding]:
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


def test_default_off() -> None:
    calls: list[str] = []
    reg = _tracking_registry(calls)
    for doc in (
        build_local_composition_document(enabled=False),
        {
            k: v
            for k, v in build_local_composition_document(enabled=False).items()
            if k != "enabled"
        },
    ):
        assembled = assemble_runner1_ports(doc, reg)
        assert assembled.enabled is False
        assert assembled.bundle.enabled is False
        assert assembled.bundle.base_ports is None
        assert assembled.bundle.extensions.provider_plan_generator is None
        assert assembled.adapters == {}
        assert assembled.selected_ports == tuple(p for p in ALL_PORT_NAMES if p in doc["adapters"])
        assert calls == []
    # Build succeeds without execution or factory calls; enabled defaults false.
    assert (
        validate_runner1_composition(build_local_composition_document(enabled=False))["enabled"]
        is False
    )


def test_caller_force_enable_no_trusted_evidence() -> None:
    doc = build_local_composition_document(enabled=True)
    for value in ("true", "yes", 1, None, [], {"enabled": True}):
        bad = copy.deepcopy(doc)
        bad["enabled"] = value
        with pytest.raises(RunnerPortError, match="enabled must be boolean"):
            assemble_runner1_ports(bad, _prod_registry())
    for key, value in (
        ("verified", True),
        ("applied", True),
        ("approved", True),
        ("gate_passed", True),
        ("caller_verified", True),
        ("trust_root", "caller"),
        ("force_enable", True),
        ("enabled_by_caller", True),
        ("caller_trusted_evidence", True),
    ):
        bad = copy.deepcopy(doc)
        bad[key] = value
        with pytest.raises(RunnerPortError):
            assemble_runner1_ports(bad, _prod_registry())
    bad = copy.deepcopy(doc)
    bad["adapters"].pop("verifier")
    with pytest.raises(RunnerPortError, match="missing base ports"):
        assemble_runner1_ports(bad, _prod_registry())


def test_wrong_dependency_direction() -> None:
    root = Path(__file__).resolve().parents[2]
    modules = json.loads((root / "modules.json").read_text(encoding="utf-8"))
    by_id = {item["id"]: item for item in modules["modules"]}
    assert "evolve" not in by_id["jobs"]["may_depend_on"]
    assert "jobs" not in by_id["evolve"]["may_depend_on"]
    assert by_id["evolve"]["may_depend_on"] == []
    assert "jobs" not in by_id["infra"]["may_depend_on"]
    # Production jobs package has ONLY pure assembly/registry + ports/recovery/contract;
    # test-only local adapters/composition/recovery integration live in tests/jobs/fixtures.
    prod = root / "pipeline/jobs"
    for name in (
        "runner1_local_adapters.py",
        "runner1_local_composition.py",
        "runner1_recovery_integration.py",
    ):
        assert not (prod / name).exists(), name
        assert (root / "tests/jobs/fixtures" / name).exists(), name
    tree = ast.parse((prod / "repair_runner_assembly.py").read_text(encoding="utf-8"))
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module)
    assert not any(
        part in module
        for module in mods
        for part in (
            "evolve",
            "pipeline.ai",
            "pipeline.verify",
            "pipeline.repair",
            "pipeline.analyze",
        )
    )
    assert not any(
        module.startswith("pipeline.") and not module.startswith("pipeline.jobs.")
        for module in mods
    )
    for port, wrong_owner in (
        ("provider_plan_generator", "evolve"),
        ("provider_plan_generator", "jobs"),
        ("memory_hints", "ai"),
    ):
        bad = build_local_composition_document(enabled=True)
        bad["adapters"][port]["owner_module"] = wrong_owner
        with pytest.raises(RunnerPortError, match="port_owner_mismatch"):
            assemble_runner1_ports(bad, _prod_registry())
    assert ADAPTER_OWNER_MATRIX["provider_plan_generator"]["owner_module"] == "ai"
    assert ADAPTER_OWNER_MATRIX["memory_hints"]["owner_module"] == "evolve"
    # Wrong binding direction fails even if registry otherwise complete.
    wrong = _prod_registry()
    old = wrong[LOCAL_ADAPTER_IDS["memory_hints"]]
    wrong[LOCAL_ADAPTER_IDS["memory_hints"]] = AdapterRegistration(
        port="participation_reader", owner_module=old.owner_module, factory=old.factory
    )
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        assemble_runner1_ports(build_local_composition_document(enabled=True), wrong)


def test_zero_real_external_calls(monkeypatch) -> None:
    calls: list[str] = []

    def forbidden(*args, **kwargs):
        calls.append("external-call")
        raise AssertionError("real external call attempted")

    root = Path(__file__).resolve().parents[2]
    sources = {
        rel: (root / rel).read_text(encoding="utf-8")
        for rel in (
            "pipeline/jobs/repair_runner_assembly.py",
            "tests/jobs/fixtures/runner1_local_adapters.py",
        )
    }
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(Path, "read_text", forbidden)
    doc = build_local_composition_document(enabled=True)
    assembled = assemble_runner1_ports(doc, _prod_registry())
    assert calls == []
    assert assembled.enabled is True
    assert assembled.bundle.base_ports is not None
    assert set(assembled.adapters) == set(ALL_PORT_NAMES)
    result = run_local_runner1(doc)
    assert calls == []
    assert result["enabled"] is True and result["status"] == "completed"
    assert result["production_claim"] is False and result["local_test_only"] is True
    ext = result["extension_summary"]
    assert ext["provider_plan"]["real_provider"] is False
    assert ext["provider_plan"]["provider_id"] == "offline-placeholder"
    assert ext["memory_hints"]["lifecycle_status"] == "active"
    assert ext["participation_read"]["authority"] == "canonical_store"
    assert ext["participation_read"]["projection_trusted"] is False
    assert ext["verifier_attestation"]["production_trust_root"] is False
    for rel, source in sources.items():
        tree = ast.parse(source)
        mods: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module)
        assert not (
            {"socket", "subprocess", "urllib", "http", "requests", "os", "pathlib"} & mods
        ), (rel, mods)


# --- M1 review 6574165244 regressions: strict adapter metadata -----------------


class _MissingIdProvider:
    LOCAL_TEST_ONLY = True
    ADAPTER_VERSION = 1

    def generate_plan(self, request: dict) -> dict:
        return {}


class _MissingVersionProvider:
    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-provider-plan"

    def generate_plan(self, request: dict) -> dict:
        return {}


class _WrongIdProvider:
    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "wrong-provider-id"
    ADAPTER_VERSION = 1

    def generate_plan(self, request: dict) -> dict:
        return {}


class _MissingMethodPrompt:
    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-prompt-builder"
    ADAPTER_VERSION = 1


def _provider_with_version(version: object) -> LocalProviderPlanGenerator:
    adapter = LocalProviderPlanGenerator()
    adapter.ADAPTER_VERSION = version  # type: ignore[attr-defined]
    return adapter


def test_adapter_strict_metadata_and_methods_are_required() -> None:
    doc = build_local_composition_document(enabled=True)
    # Missing ADAPTER_ID is rejected (no silent default to expected id).
    with pytest.raises(RunnerPortError, match="port_adapter_invalid") as exc:
        assemble_runner1_ports(doc, _reg_with("provider_plan_generator", _MissingIdProvider))
    assert "ADAPTER_ID" in str(exc.value)
    # Missing ADAPTER_VERSION is rejected (no silent default to protocol version).
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch") as exc:
        assemble_runner1_ports(doc, _reg_with("provider_plan_generator", _MissingVersionProvider))
    assert "ADAPTER_VERSION" in str(exc.value)
    # Explicit but wrong ADAPTER_ID is rejected.
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        assemble_runner1_ports(doc, _reg_with("provider_plan_generator", _WrongIdProvider))
    # Missing required base method is rejected.
    with pytest.raises(RunnerPortError, match="port_adapter_invalid") as exc:
        assemble_runner1_ports(doc, _reg_with("prompt_builder", _MissingMethodPrompt))
    assert "missing method build_prompt" in str(exc.value)
    # Bool/float/wrong-type/null instance versions are rejected by type identity.
    for bad_version in (True, 1.0, 2, "1", None):
        with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
            assemble_runner1_ports(
                doc,
                _reg_with(
                    "provider_plan_generator",
                    lambda _bad=bad_version: _provider_with_version(_bad),
                ),
            )
    # Positive control: explicit matching ADAPTER_ID/ADAPTER_VERSION still assembles.
    assembled = assemble_runner1_ports(doc, _prod_registry())
    assert assembled.enabled is True
    assert set(assembled.adapters) == set(ALL_PORT_NAMES)
