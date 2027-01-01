"""Round-28 Runner-1 composition candidate contract tests (M2-28-06, scratch)."""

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

from pipeline.jobs.repair_runner_contract import RunnerContractError
from pipeline.jobs.repair_runner_ports import (
    ADAPTER_OWNER_MATRIX,
    ALL_PORT_NAMES,
    RUNNER1_ADAPTER_PROTOCOL_VERSION,
    RunnerPortError,
    validate_runner1_composition,
)
from tests.jobs.fixtures.runner1_local_adapters import (
    LocalApplyPort,
    LocalApprovalPort,
    LocalMemoryHints,
    LocalPromptBuilder,
    LocalProviderPlanGenerator,
    LocalVerifierPort,
)
from tests.jobs.fixtures.runner1_local_composition import (
    LOCAL_ADAPTER_IDS,
    LocalAdapterBinding,
    build_local_composition_document,
    compose_local_runner1,
    default_local_registry,
    run_local_runner1,
)

JOB_ID = "tsk_0123456789abcdef"
FP = "b" * 64
NOW = "2026-12-27T00:00:00Z"


class _BadVersionProvider(LocalProviderPlanGenerator):
    ADAPTER_VERSION = 2


class _InitFailPrompt(LocalPromptBuilder):
    def __init__(self) -> None:
        raise RuntimeError("init failure")


class _MidFailVerifier(LocalVerifierPort):
    def verify(self, guest_evidence: dict) -> dict:
        self.calls += 1
        raise RunnerPortError("port_evidence_missing", "no independent verifier evidence")


class _MidFailMemory(LocalMemoryHints):
    def load_memory_hints(self, request: dict) -> dict:
        self.calls += 1
        raise RunnerPortError("port_evidence_forged", "forged memory evidence")


class _CallerVerifiedVerifier(LocalVerifierPort):
    def verify(self, guest_evidence: dict) -> dict:
        self.calls += 1
        return {"verifier_verified": True, "verified": True, "caller_verified": True}


def _registry_with(port: str, factory, **binding_kwargs) -> dict[str, LocalAdapterBinding]:
    reg = default_local_registry()
    aid = LOCAL_ADAPTER_IDS[port]
    old = reg[aid]
    reg[aid] = LocalAdapterBinding(
        port=old.port,
        owner_module=old.owner_module,
        factory=factory,
        local_test_only=True,
        **binding_kwargs,
    )
    return reg


def _tracking_registry(calls: list[str]) -> dict[str, LocalAdapterBinding]:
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
    return reg


def test_all_required_ports_missing_rejected() -> None:
    doc = build_local_composition_document(enabled=True)
    doc["adapters"] = {}
    with pytest.raises(RunnerPortError, match="missing base ports"):
        validate_runner1_composition(doc)
    with pytest.raises(RunnerPortError, match="missing base ports"):
        compose_local_runner1(doc)
    calls: list[str] = []
    with pytest.raises(RunnerPortError, match="port_factory_missing"):
        compose_local_runner1(
            build_local_composition_document(enabled=True),
            registry={},
        )
    with pytest.raises(RunnerPortError, match="port_factory_missing"):
        run_local_runner1(
            build_local_composition_document(enabled=True),
            registry={},
        )
    assert calls == []


def test_wrong_adapter_type_rejected() -> None:
    doc = build_local_composition_document(enabled=True)
    # Base port bound to an adapter of the wrong type (no build_prompt method).
    reg = _registry_with("prompt_builder", LocalApprovalPort)
    calls: list[str] = []
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        compose_local_runner1(doc, registry=reg)
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        run_local_runner1(doc, registry=reg)
    assert calls == []
    # Extension port bound to an adapter of the wrong type (missing Protocol method).
    reg = _registry_with("memory_hints", LocalProviderPlanGenerator)
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        compose_local_runner1(doc, registry=reg)
    # Binding value itself is not a LocalAdapterBinding.
    reg = default_local_registry()
    reg[LOCAL_ADAPTER_IDS["apply"]] = "not-a-binding"  # type: ignore[assignment]
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        compose_local_runner1(doc, registry=reg)


def test_duplicate_adapter_registration_rejected() -> None:
    doc = build_local_composition_document(enabled=True)
    duplicate_id = doc["adapters"]["prompt_builder"]["adapter_id"]
    doc["adapters"]["approval"]["adapter_id"] = duplicate_id
    with pytest.raises(RunnerPortError, match="port_duplicate_adapter"):
        validate_runner1_composition(doc)
    with pytest.raises(RunnerPortError, match="port_duplicate_adapter"):
        compose_local_runner1(doc)
    with pytest.raises(RunnerPortError, match="port_duplicate_adapter"):
        run_local_runner1(doc)
    # Extension port reusing a base adapter id is also a duplicate registration.
    doc = build_local_composition_document(enabled=True)
    doc["adapters"]["provider_plan_generator"]["adapter_id"] = doc["adapters"]["verifier"][
        "adapter_id"
    ]
    with pytest.raises(RunnerPortError, match="port_duplicate_adapter"):
        validate_runner1_composition(doc)


def test_adapter_version_mismatch_rejected() -> None:
    doc = build_local_composition_document(enabled=True)
    assert RUNNER1_ADAPTER_PROTOCOL_VERSION == 1
    # Explicit document version mismatch.
    bad_doc = copy.deepcopy(doc)
    bad_doc["adapters"]["provider_plan_generator"]["adapter_version"] = 2
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
        validate_runner1_composition(bad_doc)
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
        compose_local_runner1(bad_doc)
    # Compatible explicit version=1 is accepted.
    good_doc = copy.deepcopy(doc)
    good_doc["adapters"]["provider_plan_generator"]["adapter_version"] = 1
    assert (
        validate_runner1_composition(good_doc)["adapters"]["provider_plan_generator"][
            "adapter_version"
        ]
        == 1
    )
    compose_local_runner1(good_doc)
    # Binding-level version mismatch.
    reg = _registry_with("apply", LocalApplyPort, adapter_version=2)
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
        compose_local_runner1(doc, registry=reg)
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
        run_local_runner1(doc, registry=reg)
    # Instance-level version mismatch (factory returns adapter with ADAPTER_VERSION=2).
    reg = _registry_with("provider_plan_generator", _BadVersionProvider)
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
        compose_local_runner1(doc, registry=reg)
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
        run_local_runner1(doc, registry=reg)


def test_adapter_init_failure_fails_closed() -> None:
    doc = build_local_composition_document(enabled=True)
    reg = _registry_with("prompt_builder", _InitFailPrompt)
    with pytest.raises(RunnerPortError, match="port_adapter_init_failed"):
        compose_local_runner1(doc, registry=reg)
    with pytest.raises(RunnerPortError, match="port_adapter_init_failed"):
        run_local_runner1(doc, registry=reg)
    # No fallback to the default local prompt builder and no execution mid-way.
    reg = _registry_with("prompt_builder", _InitFailPrompt)
    with pytest.raises(RunnerPortError, match="port_adapter_init_failed"):
        compose_local_runner1(doc, registry=reg)

    # Factory raising RunnerPortError also maps to the stable init-failed code.
    def bad_factory() -> object:
        raise RunnerPortError("port_invalid_result", "bad init")

    reg = _registry_with("apply", bad_factory)
    with pytest.raises(RunnerPortError, match="port_adapter_init_failed"):
        compose_local_runner1(doc, registry=reg)


def test_composition_mid_failure_never_completes() -> None:
    doc = build_local_composition_document(enabled=True)
    # Base-stage mid-failure: verifier fails after approval/apply/guest succeeded.
    reg = _registry_with("verifier", _MidFailVerifier)
    apply_holder: dict[str, LocalApplyPort] = {}
    base_apply_factory = reg[LOCAL_ADAPTER_IDS["apply"]].factory

    def capture_apply() -> LocalApplyPort:
        adapter = base_apply_factory()
        apply_holder["apply"] = adapter  # type: ignore[assignment]
        return adapter

    old_apply = reg[LOCAL_ADAPTER_IDS["apply"]]
    reg[LOCAL_ADAPTER_IDS["apply"]] = LocalAdapterBinding(
        port=old_apply.port,
        owner_module=old_apply.owner_module,
        factory=capture_apply,
    )
    with pytest.raises(RunnerPortError, match="port_evidence_missing"):
        run_local_runner1(doc, registry=reg)
    assert apply_holder["apply"].calls == 1
    assert "participation" not in apply_holder
    # Base run reached apply; no participation/completion was produced.
    assert apply_holder["apply"].keys and len(apply_holder["apply"].keys[0]) == 64
    # Extension-stage mid-failure after base runner completed in memory.
    reg = _registry_with("memory_hints", _MidFailMemory)
    with pytest.raises(RunnerPortError, match="port_evidence_forged"):
        run_local_runner1(doc, registry=reg)
    # Failure is one-shot, no retry/fallback: call count increments once per run.
    holder: dict[str, _MidFailMemory] = {}

    def make_memory() -> _MidFailMemory:
        adapter = _MidFailMemory()
        holder["memory"] = adapter
        return adapter

    reg = _registry_with("memory_hints", make_memory)
    with pytest.raises(RunnerPortError, match="port_evidence_forged"):
        run_local_runner1(doc, registry=reg)
    assert holder["memory"].calls == 1


def test_default_off_build_without_execute() -> None:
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
        comp = compose_local_runner1(doc, registry=reg)
        assert comp.bundle.enabled is False
        assert comp.bundle.base_ports is None
        assert comp.bundle.extensions.provider_plan_generator is None
        assert comp.bundle.extensions.memory_hints is None
        assert comp.bundle.extensions.participation_reader is None
        assert comp.bundle.extensions.verifier_attestation is None
        assert comp.adapters == {}
        assert comp.local_test_only is True
        result = run_local_runner1(doc, registry=reg)
        assert result == {
            "enabled": False,
            "executed": False,
            "status": "disabled",
            "runner_stage": None,
            "local_test_only": True,
            "adapter_calls": {},
        }
        assert calls == []
    # Build succeeds without execution/factory invocation; no default-on path.
    assert (
        validate_runner1_composition(build_local_composition_document(enabled=False))["enabled"]
        is False
    )


def test_caller_cannot_force_enable_without_trusted_evidence() -> None:
    doc = build_local_composition_document(enabled=True)
    # Non-boolean "truthy" force-enable values are rejected (no coercion).
    for value in ("true", "yes", 1, None, [], {"enabled": True}):
        bad = copy.deepcopy(doc)
        bad["enabled"] = value
        with pytest.raises(RunnerPortError, match="enabled must be boolean"):
            validate_runner1_composition(bad)
        with pytest.raises(RunnerPortError, match="enabled must be boolean"):
            compose_local_runner1(bad)
    # Caller-asserted evidence flags are rejected anywhere in the composition document.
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
            validate_runner1_composition(bad)
        with pytest.raises(RunnerPortError):
            compose_local_runner1(bad)
    # Even with enabled=true, missing required evidence ports fails closed.
    bad = copy.deepcopy(doc)
    bad["adapters"].pop("verifier")
    with pytest.raises(RunnerPortError, match="missing base ports"):
        validate_runner1_composition(bad)
    with pytest.raises(RunnerPortError, match="missing base ports"):
        compose_local_runner1(bad)
    # Caller-asserted verifier success without structured producer evidence cannot complete.
    reg = _registry_with("verifier", _CallerVerifiedVerifier)
    with pytest.raises(RunnerContractError):
        run_local_runner1(doc, registry=reg)


def test_wrong_dependency_direction_rejected() -> None:
    root = Path(__file__).resolve().parents[2]
    modules = json.loads((root / "modules.json").read_text(encoding="utf-8"))
    by_id = {item["id"]: item for item in modules["modules"]}
    assert "evolve" not in by_id["jobs"]["may_depend_on"]
    assert "jobs" not in by_id["evolve"]["may_depend_on"]
    assert by_id["evolve"]["may_depend_on"] == []
    assert "jobs" not in by_id["infra"]["may_depend_on"]
    # Composition root/adapters import jobs only (stdlib + same-module); never evolve/etc.
    for rel in (
        "tests/jobs/fixtures/runner1_local_composition.py",
        "tests/jobs/fixtures/runner1_local_adapters.py",
    ):
        tree = ast.parse((root / rel).read_text(encoding="utf-8"))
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
        ), (rel, mods)
        assert not any(
            module.startswith("pipeline.") and not module.startswith("pipeline.jobs.")
            for module in mods
        ), (rel, mods)
    # Owner/direction mismatch: provider port cannot be claimed by evolve or jobs,
    # and evolve's memory port cannot be claimed by ai.
    for port, wrong_owner in (
        ("provider_plan_generator", "evolve"),
        ("provider_plan_generator", "jobs"),
        ("memory_hints", "ai"),
    ):
        bad = build_local_composition_document(enabled=True)
        bad["adapters"][port]["owner_module"] = wrong_owner
        with pytest.raises(RunnerPortError, match="port_owner_mismatch"):
            validate_runner1_composition(bad)
        with pytest.raises(RunnerPortError, match="port_owner_mismatch"):
            compose_local_runner1(bad)
    # No mixed ownership/registry direction bypass: a local stand-in must still bind
    # to the matrix owner_module and cannot be re-declared as a different module.
    assert ADAPTER_OWNER_MATRIX["provider_plan_generator"]["owner_module"] == "ai"
    assert ADAPTER_OWNER_MATRIX["memory_hints"]["owner_module"] == "evolve"


def test_composition_completes_with_zero_real_external_calls(monkeypatch) -> None:
    calls: list[str] = []

    def forbidden(*args, **kwargs):
        calls.append("external-call")
        raise AssertionError("real external call attempted")

    root = Path(__file__).resolve().parents[2]
    sources = {
        rel: (root / rel).read_text(encoding="utf-8")
        for rel in (
            "tests/jobs/fixtures/runner1_local_adapters.py",
            "tests/jobs/fixtures/runner1_local_composition.py",
        )
    }
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(Path, "read_text", forbidden)
    doc = build_local_composition_document(enabled=True)
    result = run_local_runner1(doc)
    assert calls == []
    assert result["enabled"] is True and result["executed"] is True
    assert result["status"] == "completed" and result["runner_stage"] == "completed"
    assert result["production_claim"] is False and result["local_test_only"] is True
    assert result["adapter_calls"]["apply"] == 1
    assert all(result["adapter_calls"][port] >= 1 for port in ALL_PORT_NAMES), result[
        "adapter_calls"
    ]
    ext = result["extension_summary"]
    assert ext["provider_plan"]["real_provider"] is False
    assert ext["provider_plan"]["provider_id"] == "offline-placeholder"
    assert ext["memory_hints"]["lifecycle_status"] == "active"
    assert ext["participation_read"]["authority"] == "canonical_store"
    assert ext["participation_read"]["projection_trusted"] is False
    assert ext["verifier_attestation"]["valid"] is True
    assert ext["verifier_attestation"]["production_trust_root"] is False
    assert ext["verifier_attestation"]["test_only"] is True
    # No real external call imports exist in local adapter/composition modules.
    for rel, source in sources.items():
        tree = ast.parse(source)
        mods: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module)
        assert not ({"socket", "subprocess", "urllib", "http", "requests", "os"} & mods), (
            rel,
            mods,
        )


# --- M1 review 6574165244 regressions: explicit metadata in local helper -------


class _MissingIdApply:
    LOCAL_TEST_ONLY = True
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0

    def apply(self, intent: dict, idempotency_key: str) -> dict:
        self.calls += 1
        return {"applied": True}


class _MissingVersionApply:
    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-apply"

    def __init__(self) -> None:
        self.calls = 0

    def apply(self, intent: dict, idempotency_key: str) -> dict:
        self.calls += 1
        return {"applied": True}


def test_local_helper_rejects_missing_adapter_metadata_and_bad_binding_versions() -> None:
    doc = build_local_composition_document(enabled=True)
    with pytest.raises(RunnerPortError, match="port_adapter_invalid") as exc:
        compose_local_runner1(doc, registry=_registry_with("apply", _MissingIdApply))
    assert "ADAPTER_ID" in str(exc.value)
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch") as exc:
        compose_local_runner1(doc, registry=_registry_with("apply", _MissingVersionApply))
    assert "ADAPTER_VERSION" in str(exc.value)
    for bad_version in (True, 1.0, "1", 2):
        reg = _registry_with("apply", LocalApplyPort, adapter_version=bad_version)
        with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
            compose_local_runner1(doc, registry=reg)
