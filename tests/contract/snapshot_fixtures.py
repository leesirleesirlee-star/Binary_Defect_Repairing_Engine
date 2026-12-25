"""Test-only helpers for #448 snapshot/manifest/record/freeze negative tests.

This module lives under tests/ and is NEVER imported by production code. Public builders in
schemas/ expose no environment override/injection parameter. These helpers intentionally
construct test-only snapshots (capture_source=test_only_injection) and tampered/forged
artifacts so tests can prove that authoritative validators and builders reject them.
"""

from __future__ import annotations

import copy
from typing import Any

from schemas import oracle_semantics
from schemas.compiler_runtime import (
    TEST_ONLY_CAPTURE_SOURCE,
    capture_runtime_snapshot,
    compiler_manifest_reference,
    compiler_manifest_sha256,
    compiler_runtime_snapshot_sha256,
    derive_compiler_manifest_id,
    derive_instantiation_record_v2_id,
    derive_runtime_snapshot_id,
    instantiation_record_v2_sha256,
    runtime_snapshot_reference,
)

COMPILER_KEYS = (
    "compiler_id",
    "version",
    "rule_set_version",
    "manifest_version",
    "implementation_sha256",
)


def set_path(document: Any, path: str, value: Any) -> None:
    keys = path.split(".")
    target = document
    for key in keys[:-1]:
        target = target[key]
    target[keys[-1]] = value


def drop_path(document: Any, path: str) -> None:
    keys = path.split(".")
    target = document
    for key in keys[:-1]:
        target = target[key]
    del target[keys[-1]]


def rehash_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    snapshot["snapshot_sha256"] = compiler_runtime_snapshot_sha256(snapshot)
    snapshot["snapshot_id"] = derive_runtime_snapshot_id(snapshot)
    return snapshot


def mutated_snapshot(
    production_snapshot: dict[str, Any] | None = None,
    *,
    mutations: dict[str, Any] | None = None,
    drops: tuple[str, ...] = (),
) -> dict[str, Any]:
    snapshot = (
        copy.deepcopy(production_snapshot)
        if production_snapshot is not None
        else capture_runtime_snapshot()
    )
    for path, value in (mutations or {}).items():
        set_path(snapshot, path, value)
    for path in drops:
        drop_path(snapshot, path)
    return rehash_snapshot(snapshot)


def make_test_only_snapshot(*, mutations: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a hash-consistent test-only snapshot (never accepted by authoritative paths)."""
    snapshot = mutated_snapshot(mutations=mutations)
    set_path(snapshot, "hashed_fields.capture_source", TEST_ONLY_CAPTURE_SOURCE)
    return rehash_snapshot(snapshot)


def rehash_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    manifest["manifest_sha256"] = compiler_manifest_sha256(manifest)
    manifest["manifest_id"] = derive_compiler_manifest_id(manifest)
    return manifest


def rehash_record(record: dict[str, Any]) -> dict[str, Any]:
    record["instantiation_record_id"] = derive_instantiation_record_v2_id(record)
    return record


def forge_manifest_for_snapshot(
    manifest: dict[str, Any], snapshot: dict[str, Any]
) -> dict[str, Any]:
    forged = copy.deepcopy(manifest)
    forged["runtime_snapshot"] = runtime_snapshot_reference(snapshot)
    snapshot_compiler = snapshot["hashed_fields"]["compiler"]
    for key in COMPILER_KEYS:
        forged["compiler"][key] = snapshot_compiler[key]
    return rehash_manifest(forged)


def forge_chain_for_snapshot(output: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, Any]:
    """Re-bind a production output's manifest/record to an arbitrary snapshot (test-only)."""
    forged = copy.deepcopy(output)
    manifest = forge_manifest_for_snapshot(forged["compiler_manifest"], snapshot)
    record = copy.deepcopy(forged["instantiation_record"])
    record["runtime_snapshot"] = runtime_snapshot_reference(snapshot)
    record["compiler_manifest"] = compiler_manifest_reference(manifest)
    snapshot_compiler = snapshot["hashed_fields"]["compiler"]
    for key in COMPILER_KEYS:
        record["compiler"][key] = snapshot_compiler[key]
    rehash_record(record)
    forged["runtime_snapshot"] = snapshot
    forged["runtime_snapshot_id"] = snapshot["snapshot_id"]
    forged["runtime_snapshot_sha256"] = snapshot["snapshot_sha256"]
    forged["compiler_manifest"] = manifest
    forged["compiler_manifest_id"] = manifest["manifest_id"]
    forged["compiler_manifest_sha256"] = manifest["manifest_sha256"]
    forged["instantiation_record"] = record
    forged["instantiation_record_sha256"] = instantiation_record_v2_sha256(record)
    return forged


def freeze_artifacts(output: dict[str, Any]) -> dict[str, Any]:
    return {
        **output,
        "oracle_profile": oracle_semantics.get_normative_profile("OracleExitV1", 1),
        "instantiation_record": output["instantiation_record"],
        "runtime_snapshot": output["runtime_snapshot"],
        "compiler_manifest": output["compiler_manifest"],
        "contract_bytes": output["contract_bytes"],
        "binary_sha256": output["contract"]["binary_sha256"],
        "case_set_v3_sha256": output["case_set_v3_sha256"],
        "execution_case_set_sha256": output["execution_case_set_sha256"],
        "job_id": output["job_id"],
        "input_request_fingerprint": output["input_request_fingerprint"],
        "user_intent_sha256": output["user_intent_sha256"],
        "deterministic_facts": output["instantiation_record"]["deterministic_facts"],
    }
