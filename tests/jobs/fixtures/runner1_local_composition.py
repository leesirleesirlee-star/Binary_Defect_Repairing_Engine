"""Runner-1 local composition root (A1 JSON/CLI seam; scratch/test-only; M2-27-05).

Unique composition-root responsibility: validate the Runner1CompositionV1 JSON
document, resolve adapters strictly (no silent fallback/substitution), inject
ports in a fixed order, own adapter lifecycle for one local execution, and
propagate failures. Default off: disabled documents never instantiate/call
adapters. This module is a separate jobs-owned entry (not imported by the pure
contract/ports modules and not an owner-module production adapter); real
owner adapters are reached via explicit A1 JSON/CLI or A1-owner public APIs in
a production composition root. Local adapters are in-memory scratch test
stand-ins only; no real provider/model/repair/guest/verifier execution.
"""

from __future__ import annotations

import argparse
import copy
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pipeline.jobs.repair_runner_contract import (
    RunnerContractError,
    execute_runner_contract,
    new_runner_job_state,
)
from pipeline.jobs.repair_runner_ports import (
    A1_TRANSPORT,
    ADAPTER_OWNER_MATRIX,
    ALL_PORT_NAMES,
    BASE_PORT_NAMES,
    COMPOSITION_KIND,
    EXTENSION_PORT_NAMES,
    RUNNER1_ADAPTER_PROTOCOL_VERSION,
    RUNNER1_PORTS_SCHEMA_VERSION,
    Runner1CompositionBundle,
    RunnerPortError,
    compose_runner1_ports,
    validate_participation_read,
    validate_provider_plan_result,
    validate_runner1_composition,
)
from tests.jobs.fixtures.runner1_local_adapters import (
    HEX_A,
    HEX_B,
    HEX_C,
    HEX_D,
    HEX_E,
    HEX_F,
    LocalApplyPort,
    LocalApprovalPort,
    LocalGatedPromptService,
    LocalGuestEvidencePort,
    LocalMemoryHints,
    LocalParticipationPort,
    LocalParticipationReader,
    LocalPromptBuilder,
    LocalProviderPlanGenerator,
    LocalRevocationLookup,
    LocalVerifierAttestation,
    LocalVerifierPort,
)

LOCAL_COMPOSITION_REF = "runner1-local-test-composition"
LOCAL_TEST_ONLY = True
DEFAULT_JOB_ID = "tsk_0123456789abcdef"
DEFAULT_REQUEST_FINGERPRINT = HEX_B
DEFAULT_NOW = "2026-12-27T00:00:00Z"
BASE_METHODS: dict[str, tuple[str, ...]] = {
    "prompt_builder": ("build_prompt",),
    "gated_prompt_service": ("gated_prompt",),
    "approval": ("verify_approval",),
    "apply": ("apply",),
    "guest_evidence": ("collect_guest_evidence",),
    "verifier": ("verify",),
    "participation": ("record_participation",),
}
LOCAL_ADAPTER_IDS: dict[str, str] = {
    "prompt_builder": "local-test-prompt-builder",
    "gated_prompt_service": "local-test-gated-prompt",
    "approval": "local-test-approval",
    "apply": "local-test-apply",
    "guest_evidence": "local-test-guest-evidence",
    "verifier": "local-test-verifier",
    "participation": "local-test-participation",
    "provider_plan_generator": "local-test-provider-plan",
    "memory_hints": "local-test-memory-hints",
    "participation_reader": "local-test-participation-reader",
    "verifier_attestation": "local-test-verifier-attestation",
}


@dataclass(frozen=True)
class LocalAdapterBinding:
    """One scratch adapter binding: logical port/owner + local-test factory."""

    port: str
    owner_module: str
    factory: Callable[[], Any]
    local_test_only: bool = True
    implementer: str = "local-test"
    adapter_version: int = RUNNER1_ADAPTER_PROTOCOL_VERSION


@dataclass(frozen=True)
class LocalRunner1Composition:
    """Composition result: validated bundle + instantiated adapter instances."""

    bundle: Runner1CompositionBundle
    adapters: dict[str, Any]
    selected_ports: tuple[str, ...]
    local_test_only: bool = True


def default_local_registry() -> dict[str, LocalAdapterBinding]:
    """Fresh registry of the 11 local test adapters (fixed per-port IDs)."""

    classes: dict[str, type] = {
        "prompt_builder": LocalPromptBuilder,
        "gated_prompt_service": LocalGatedPromptService,
        "approval": LocalApprovalPort,
        "apply": LocalApplyPort,
        "guest_evidence": LocalGuestEvidencePort,
        "verifier": LocalVerifierPort,
        "participation": LocalParticipationPort,
        "provider_plan_generator": LocalProviderPlanGenerator,
        "memory_hints": LocalMemoryHints,
        "participation_reader": LocalParticipationReader,
        "verifier_attestation": LocalVerifierAttestation,
    }
    return {
        LOCAL_ADAPTER_IDS[port]: LocalAdapterBinding(
            port=port,
            owner_module=ADAPTER_OWNER_MATRIX[port]["owner_module"],
            factory=classes[port],
        )
        for port in ALL_PORT_NAMES
    }


def build_local_composition_document(*, enabled: bool = False) -> dict[str, Any]:
    """A valid A1 Runner1CompositionV1 JSON document wired to local test adapters."""

    return {
        "schema_version": RUNNER1_PORTS_SCHEMA_VERSION,
        "kind": COMPOSITION_KIND,
        "enabled": enabled,
        "transport": A1_TRANSPORT,
        "default_timeout_seconds": 30,
        "composition_ref": LOCAL_COMPOSITION_REF,
        "adapters": {
            port: {
                "adapter_id": LOCAL_ADAPTER_IDS[port],
                "owner_module": ADAPTER_OWNER_MATRIX[port]["owner_module"],
                "public_api": f"local-test-adapter:{port}",
                "transport": A1_TRANSPORT,
            }
            for port in ALL_PORT_NAMES
        },
    }


def _check_adapter(
    port: str,
    adapter: Any,
    spec: Mapping[str, Any],
    expected_version: int = RUNNER1_ADAPTER_PROTOCOL_VERSION,
) -> None:
    if adapter is None:
        raise RunnerPortError("port_adapter_missing", f"factory returned None for {port}")
    if getattr(adapter, "LOCAL_TEST_ONLY", False) is not True:
        raise RunnerPortError(
            "port_adapter_invalid",
            f"{port} adapter lacks LOCAL_TEST_ONLY scratch marker; "
            "production adapters belong to owner modules",
        )
    adapter_version = getattr(adapter, "ADAPTER_VERSION", RUNNER1_ADAPTER_PROTOCOL_VERSION)
    if type(adapter_version) is not int or adapter_version != expected_version:
        raise RunnerPortError(
            "port_adapter_version_mismatch",
            f"{port} adapter instance version {adapter_version!r} != {expected_version}",
        )
    if port in BASE_METHODS:
        for method in BASE_METHODS[port]:
            if not callable(getattr(adapter, method, None)):
                raise RunnerPortError(
                    "port_adapter_invalid", f"{port} adapter missing method {method}"
                )
    if spec.get("adapter_id") != getattr(adapter, "ADAPTER_ID", spec.get("adapter_id")):
        raise RunnerPortError("port_adapter_invalid", f"{port} adapter id mismatch")


def compose_local_runner1(
    document: Any,
    *,
    registry: Mapping[str, LocalAdapterBinding] | None = None,
) -> LocalRunner1Composition:
    """Strictly resolve all selected adapters and assemble base+extension ports.

    Default off: a disabled/omitted-enabled document returns an empty disabled
    composition without touching the registry or calling any factory. Enabled
    documents require every selected port's adapter_id to have a matching local
    binding (same port, owner_module, local-test marker); missing/wrong entries
    fail closed and are never silently replaced by another/fake adapter.
    """

    validated = validate_runner1_composition(document)
    selected = tuple(port for port in ALL_PORT_NAMES if port in validated["adapters"])
    if validated["enabled"] is not True:
        disabled = compose_runner1_ports(validated, factories=None)
        return LocalRunner1Composition(
            bundle=disabled, adapters={}, selected_ports=selected, local_test_only=True
        )
    reg = default_local_registry() if registry is None else registry
    if not isinstance(reg, Mapping):
        raise RunnerPortError("port_factories_required", "local adapter registry must be a mapping")
    captured: dict[str, Any] = {}
    factories: dict[str, Callable[[Mapping[str, Any]], Any]] = {}
    for port in selected:
        spec = validated["adapters"][port]
        adapter_id = spec["adapter_id"]
        binding = reg.get(adapter_id)
        if binding is None:
            raise RunnerPortError(
                "port_factory_missing",
                f"no local adapter registered for {adapter_id} ({port}); no fallback substitution",
            )
        if not isinstance(binding, LocalAdapterBinding):
            raise RunnerPortError(
                "port_adapter_invalid", f"{adapter_id} is not a LocalAdapterBinding"
            )
        if binding.local_test_only is not True:
            raise RunnerPortError(
                "port_adapter_invalid", f"{adapter_id} is not marked local_test_only"
            )
        if binding.port != port:
            raise RunnerPortError(
                "port_adapter_invalid",
                f"adapter {adapter_id} is registered for {binding.port}, not {port}",
            )
        expected_owner = ADAPTER_OWNER_MATRIX[port]["owner_module"]
        if binding.owner_module != expected_owner or spec["owner_module"] != expected_owner:
            raise RunnerPortError(
                "port_owner_mismatch",
                f"adapter {adapter_id} owner mismatch for {port}; expected {expected_owner}",
            )
        if binding.adapter_version != RUNNER1_ADAPTER_PROTOCOL_VERSION:
            raise RunnerPortError(
                "port_adapter_version_mismatch",
                f"adapter {adapter_id} binding version {binding.adapter_version!r} != "
                f"{RUNNER1_ADAPTER_PROTOCOL_VERSION}",
            )
        spec_version = spec.get("adapter_version", RUNNER1_ADAPTER_PROTOCOL_VERSION)
        if spec_version != binding.adapter_version:
            raise RunnerPortError(
                "port_adapter_version_mismatch",
                f"adapter {adapter_id} spec version {spec_version!r} != binding "
                f"{binding.adapter_version!r}",
            )

        def _factory(
            _spec: Mapping[str, Any],
            _binding: LocalAdapterBinding = binding,
            _port: str = port,
            _aid: str = adapter_id,
        ) -> Any:
            try:
                adapter = _binding.factory()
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
            if adapter is not None and getattr(adapter, "ADAPTER_ID", _aid) != _aid:
                raise RunnerPortError(
                    "port_adapter_invalid", f"{_port} adapter id mismatch for {_aid}"
                )
            _check_adapter(_port, adapter, _spec, _binding.adapter_version)
            captured[_port] = adapter
            return adapter

        factories[adapter_id] = _factory
    bundle = compose_runner1_ports(validated, factories=factories)
    return LocalRunner1Composition(
        bundle=bundle, adapters=captured, selected_ports=selected, local_test_only=True
    )


def _adapter_call_count(adapter: Any) -> int:
    calls = getattr(adapter, "calls", 0)
    if isinstance(calls, list):
        return len(calls)
    return calls if isinstance(calls, int) else 0


def run_local_runner1(
    document: Any,
    *,
    registry: Mapping[str, LocalAdapterBinding] | None = None,
    job_id: str = DEFAULT_JOB_ID,
    request_fingerprint: str = DEFAULT_REQUEST_FINGERPRINT,
    now: str = DEFAULT_NOW,
    request: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute the local scratch runner end-to-end with local adapters only.

    Disabled documents return a disabled result and instantiate no adapters.
    Enabled documents assemble all required base ports + selected extensions,
    drive #505 execute_runner_contract, then exercise the selected extension
    ports with deterministic requests. Errors propagate (fail closed); no
    provider/model/network/repair/guest/verifier side effects occur.
    """

    composition = compose_local_runner1(document, registry=registry)
    if composition.bundle.enabled is not True:
        return {
            "enabled": False,
            "executed": False,
            "status": "disabled",
            "runner_stage": None,
            "local_test_only": True,
            "adapter_calls": {},
        }
    base = composition.bundle.base_ports
    if base is None:
        raise RunnerPortError("port_adapter_missing", "enabled composition has no base ports")
    state = new_runner_job_state(
        job_id,
        request_fingerprint,
        artifact_digests={"binary": HEX_D, "contract": HEX_E},
        enabled=True,
    )
    req = dict(request or {"job_id": job_id, "request_fingerprint": request_fingerprint})
    req.setdefault("job_id", job_id)
    req.setdefault("request_fingerprint", request_fingerprint)
    executed = execute_runner_contract(state, base, config={"enabled": True}, request=req, now=now)
    extension_summary: dict[str, Any] = {
        "provider_plan": None,
        "memory_hints": None,
        "participation_read": None,
        "verifier_attestation": None,
    }
    ext = composition.bundle.extensions
    if ext.provider_plan_generator is not None:
        provider_req = {
            "schema_version": "ProviderPlanRequestV1",
            "job_id": job_id,
            "request_fingerprint": request_fingerprint,
            "prompt_sha256": HEX_A,
            "arm": "evolve",
            "prompt_provenance_sha256": HEX_B,
            "provider_policy_ref": "local-test-provider-policy",
            "allowed_provider_ids": ["offline-placeholder"],
            "budget": {"max_tokens": 128, "max_usd": 0, "timeout_seconds": 30},
            "attempt": 1,
            "now": now,
        }
        plan = ext.provider_plan_generator.generate_plan(provider_req)
        validate_provider_plan_result(plan, provider_req)
        extension_summary["provider_plan"] = {
            "real_provider": plan["real_provider"],
            "provider_id": plan["provider"]["provider_id"],
            "plan_sha256": plan["plan_sha256"],
            "plan_record_sha256": plan["plan_record_sha256"],
        }
        if plan["real_provider"] is not False:
            raise RunnerPortError(
                "port_evidence_forged",
                "local composition must remain offline (real_provider=false)",
            )
    if ext.memory_hints is not None:
        memory_req = {
            "schema_version": "MemoryHintsRequestV1",
            "job_id": job_id,
            "request_fingerprint": request_fingerprint,
            "binary_sha256": HEX_D,
            "contract_sha256": HEX_E,
            "case_id": "local-test-case-1",
            "defect_class": "local-test-defect",
            "now": now,
            "expected_snapshot_sha256": HEX_F,
            "expected_ledger_sha256": HEX_A,
            "expected_ledger_revision": 1,
            "timeout_seconds": 30,
        }
        hints = ext.memory_hints.load_memory_hints(memory_req)
        extension_summary["memory_hints"] = {
            "lifecycle_status": hints["lifecycle_status"],
            "prompt_hint_ids": list(hints["prompt_hint_ids"]),
            "snapshot_sha256": hints["snapshot_sha256"],
            "ledger_revision": hints["ledger_revision"],
        }
    if ext.participation_reader is not None:
        read_req = {
            "schema_version": "ParticipationReadRequestV1",
            "job_id": job_id,
            "request_fingerprint": request_fingerprint,
            "now": now,
            "timeout_seconds": 30,
        }
        read = ext.participation_reader.read(read_req)
        validate_participation_read(read, read_req)
        extension_summary["participation_read"] = {
            "found": read["found"],
            "authority": read["authority"],
            "projection_trusted": read["projection_trusted"],
            "participation_id": read["participation_id"],
        }
    if ext.verifier_attestation is not None:
        att = ext.verifier_attestation.attest(
            {
                "job_id": job_id,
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
            "job_id": job_id,
            "request_fingerprint": request_fingerprint,
            "candidate_digest": HEX_C,
            "original_binary_digest": HEX_D,
            "contract_digest": HEX_E,
            "result_digest": HEX_F,
            "environment_ref": "local-test-env",
            "expected_issuer_ids": ["local-test-issuer"],
            "expected_key_ids": ["local-test-key-1"],
            "trust_policy_ref": "local-test-trust-policy",
            "now": now,
        }
        check = ext.verifier_attestation.verify_attestation(
            att,
            expected=expectations,
            trust_policy_ref="local-test-trust-policy",
            now=now,
            revocation_lookup=LocalRevocationLookup(),
        )
        extension_summary["verifier_attestation"] = {
            "valid": check["valid"],
            "reason_code": check["reason_code"],
            "issuer_key_trust": check["issuer_key_trust"],
            "production_trust_root": check["claims"]["production_trust_root"],
            "test_only": check["claims"]["test_only"],
        }
    calls = {
        port: _adapter_call_count(adapter) for port, adapter in sorted(composition.adapters.items())
    }
    return {
        "enabled": True,
        "executed": True,
        "status": "completed",
        "local_test_only": True,
        "composition_ref": composition.bundle.composition_ref,
        "transport": composition.bundle.transport,
        "runner_stage": executed.get("stage"),
        "job_id": job_id,
        "selected_ports": list(composition.selected_ports),
        "base_ports_present": list(BASE_PORT_NAMES),
        "extensions_present": [p for p in EXTENSION_PORT_NAMES if p in composition.selected_ports],
        "apply_idempotency_key": executed.get("apply_idempotency_key"),
        "participation_id": executed.get("participation_id"),
        "extension_summary": extension_summary,
        "adapter_calls": calls,
        "production_claim": False,
    }


def main(argv: list[str] | None = None) -> int:
    """Local A1 JSON/CLI entry: read a composition document, run local scratch execution."""

    parser = argparse.ArgumentParser(
        description="Runner-1 local scratch composition entry (A1 JSON/CLI seam; test-only)"
    )
    parser.add_argument(
        "--composition-doc", required=True, help="path to Runner1CompositionV1 JSON"
    )
    parser.add_argument("--job-id", default=DEFAULT_JOB_ID)
    parser.add_argument("--request-fingerprint", default=DEFAULT_REQUEST_FINGERPRINT)
    parser.add_argument("--now", default=DEFAULT_NOW)
    args = parser.parse_args(argv)
    try:
        raw = Path(args.composition_doc).read_text(encoding="utf-8")
        document = json.loads(raw)
        result = run_local_runner1(
            document,
            job_id=args.job_id,
            request_fingerprint=args.request_fingerprint,
            now=args.now,
        )
    except (RunnerPortError, RunnerContractError, OSError, ValueError, json.JSONDecodeError) as exc:
        code = getattr(exc, "code", "composition_error")
        payload = {
            "enabled": None,
            "executed": False,
            "status": "failed",
            "error": code,
            "detail": str(exc),
            "local_test_only": True,
            "production_claim": False,
        }
        print(json.dumps(payload, sort_keys=True))
        return 2
    payload = copy.deepcopy(result)
    print(json.dumps(payload, sort_keys=True))
    return 0 if result.get("enabled") is True and result.get("status") == "completed" else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
