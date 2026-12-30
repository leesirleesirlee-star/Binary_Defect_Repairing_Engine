"""Jobs-owned pure Runner-1 assembly/registration boundary (M1-RUN-03).

module:jobs owns ONLY pure assembly/registration for Runner ports:
- validates Runner1CompositionV1 documents (ports/DTOs stay in jobs);
- resolves externally injected adapter registrations strictly (adapter id/port/
  owner/version/type/init failure fail closed; no silent fallback);
- default off (disabled documents never call factories);
- builds RunnerPorts + extension ports for an outer owner composition root.

This module contains NO concrete adapters, NO local composition root, NO
filesystem/network/subprocess/CLI I/O, and NO evolve/ai/verify/repair imports.
Concrete adapters belong to their owner modules and are injected by outer owner
code (A1 JSON/CLI or approved entry); test-only local adapters live under
tests/jobs/fixtures and are not part of the production jobs package.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from pipeline.jobs.repair_runner_ports import (
    ADAPTER_OWNER_MATRIX,
    ALL_PORT_NAMES,
    RUNNER1_ADAPTER_PROTOCOL_VERSION,
    Runner1CompositionBundle,
    RunnerPortError,
    compose_runner1_ports,
    validate_runner1_composition,
)

BASE_METHODS: dict[str, tuple[str, ...]] = {
    "prompt_builder": ("build_prompt",),
    "gated_prompt_service": ("gated_prompt",),
    "approval": ("verify_approval",),
    "apply": ("apply",),
    "guest_evidence": ("collect_guest_evidence",),
    "verifier": ("verify",),
    "participation": ("record_participation",),
}


@dataclass(frozen=True)
class AdapterRegistration:
    """Externally injected concrete adapter registration for one port."""

    port: str
    owner_module: str
    factory: Callable[[], Any]
    adapter_version: int = RUNNER1_ADAPTER_PROTOCOL_VERSION


@dataclass(frozen=True)
class Runner1Assembly:
    """Pure assembly result: assembled ports plus captured adapter instances."""

    enabled: bool
    bundle: Runner1CompositionBundle
    adapters: dict[str, Any]
    selected_ports: tuple[str, ...]


def _validate_adapter(
    port: str,
    adapter: Any,
    spec: Mapping[str, Any],
    expected_version: int,
    *,
    require_local_test_only: bool,
) -> None:
    if adapter is None:
        raise RunnerPortError("port_adapter_missing", f"factory returned None for {port}")
    if require_local_test_only and getattr(adapter, "LOCAL_TEST_ONLY", False) is not True:
        raise RunnerPortError(
            "port_adapter_invalid",
            f"{port} adapter is not marked LOCAL_TEST_ONLY",
        )
    version = getattr(adapter, "ADAPTER_VERSION", RUNNER1_ADAPTER_PROTOCOL_VERSION)
    if type(version) is not int or version != expected_version:
        raise RunnerPortError(
            "port_adapter_version_mismatch",
            f"{port} adapter instance version {version!r} != {expected_version}",
        )
    if port in BASE_METHODS:
        for method in BASE_METHODS[port]:
            if not callable(getattr(adapter, method, None)):
                raise RunnerPortError(
                    "port_adapter_invalid", f"{port} adapter missing method {method}"
                )
    expected_id = spec.get("adapter_id")
    if expected_id != getattr(adapter, "ADAPTER_ID", expected_id):
        raise RunnerPortError("port_adapter_invalid", f"{port} adapter id mismatch")


def assemble_runner1_ports(
    document: Any,
    registry: Mapping[str, AdapterRegistration] | None,
    *,
    require_local_test_only: bool = False,
) -> Runner1Assembly:
    """Pure assembly/registration: validate, strictly resolve, inject, default off.

    No adapter factory is called for disabled documents. Missing/wrong/duplicate/
    version/init-failed adapters fail closed; no fallback or substitute adapter is
    selected. Concrete adapters are supplied by the caller (outer owner code);
    production assembly does not require a LOCAL_TEST_ONLY marker unless the
    caller explicitly requests it (test fixture policy).
    """

    validated = validate_runner1_composition(document)
    selected = tuple(port for port in ALL_PORT_NAMES if port in validated["adapters"])
    if validated["enabled"] is not True:
        disabled = compose_runner1_ports(validated, factories=None)
        return Runner1Assembly(enabled=False, bundle=disabled, adapters={}, selected_ports=selected)
    if not isinstance(registry, Mapping):
        raise RunnerPortError(
            "port_factories_required", "enabled assembly requires an external adapter registry"
        )
    preflight: list[tuple[str, Mapping[str, Any], str, AdapterRegistration]] = []
    for port in selected:
        spec = validated["adapters"][port]
        adapter_id = spec["adapter_id"]
        registration = registry.get(adapter_id)
        if registration is None:
            raise RunnerPortError(
                "port_factory_missing",
                f"no external adapter registered for {adapter_id} ({port}); no fallback",
            )
        if not isinstance(registration, AdapterRegistration):
            raise RunnerPortError(
                "port_adapter_invalid", f"{adapter_id} is not an AdapterRegistration"
            )
        if registration.port != port:
            raise RunnerPortError(
                "port_adapter_invalid",
                f"adapter {adapter_id} is registered for {registration.port}, not {port}",
            )
        expected_owner = ADAPTER_OWNER_MATRIX[port]["owner_module"]
        if registration.owner_module != expected_owner or spec["owner_module"] != expected_owner:
            raise RunnerPortError(
                "port_owner_mismatch",
                f"adapter {adapter_id} owner mismatch for {port}; expected {expected_owner}",
            )
        if (
            type(registration.adapter_version) is not int
            or registration.adapter_version != RUNNER1_ADAPTER_PROTOCOL_VERSION
        ):
            raise RunnerPortError(
                "port_adapter_version_mismatch",
                f"adapter {adapter_id} registration version {registration.adapter_version!r} "
                f"!= {RUNNER1_ADAPTER_PROTOCOL_VERSION}",
            )
        spec_version = spec.get("adapter_version", RUNNER1_ADAPTER_PROTOCOL_VERSION)
        if type(spec_version) is not int or spec_version != registration.adapter_version:
            raise RunnerPortError(
                "port_adapter_version_mismatch",
                f"adapter {adapter_id} spec version {spec_version!r} != registration "
                f"{registration.adapter_version!r}",
            )
        if not callable(registration.factory):
            raise RunnerPortError(
                "port_adapter_invalid", f"adapter {adapter_id} factory not callable"
            )
        preflight.append((port, spec, adapter_id, registration))
    captured: dict[str, Any] = {}
    factories: dict[str, Callable[[Mapping[str, Any]], Any]] = {}
    for port, _doc_spec, adapter_id, registration in preflight:

        def _factory(
            _spec: Mapping[str, Any],
            _registration: AdapterRegistration = registration,
            _port: str = port,
            _aid: str = adapter_id,
        ) -> Any:
            try:
                adapter = _registration.factory()
            except RunnerPortError as exc:
                raise RunnerPortError(
                    "port_adapter_init_failed",
                    f"{_port} adapter {_aid} init failed: {exc.code}",
                ) from exc
            except Exception as exc:
                raise RunnerPortError(
                    "port_adapter_init_failed",
                    f"{_port} adapter {_aid} init failed: {type(exc).__name__}",
                ) from exc
            _validate_adapter(
                _port,
                adapter,
                _spec,
                _registration.adapter_version,
                require_local_test_only=require_local_test_only,
            )
            captured[_port] = adapter
            return adapter

        factories[adapter_id] = _factory
    bundle = compose_runner1_ports(validated, factories=factories)
    return Runner1Assembly(enabled=True, bundle=bundle, adapters=captured, selected_ports=selected)


__all__ = [
    "AdapterRegistration",
    "BASE_METHODS",
    "Runner1Assembly",
    "assemble_runner1_ports",
]
