"""#448 CompilerRuntimeSnapshotV1 / CompilerManifestV1 / RecordV2 / FreezeV3 tests.

Provenance/reproducibility tests only: no Guest proof, independent verifier trust root,
signing attestation, P0-7 or P0-10 completion is claimed or tested here.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import os
import platform
import sys
import sysconfig
from importlib import metadata as importlib_metadata
from pathlib import Path
from types import SimpleNamespace

import pytest
from jsonschema import Draft202012Validator

from schemas import compiler_runtime as cr
from schemas import oracle_semantics
from schemas.compiler_runtime import (
    CANONICAL_DOMAIN_SEPARATION,
    CANONICAL_JSON_ID,
    CANONICAL_JSON_VERSION,
    COMPILER_ID,
    COMPILER_IMPLEMENTATION_FILES,
    COMPILER_VERSION_V2,
    CRITICAL_DEPENDENCIES,
    FREEZE_V3_SCHEMA,
    MANIFEST_SCHEMA,
    MANIFEST_VERSION,
    RECORD_V2_SCHEMA,
    RULE_SET_VERSION_V2,
    SCHEMA_BUNDLE_ENTRIES,
    SCHEMA_BUNDLE_VERSION,
    SNAPSHOT_SCHEMA,
    SNAPSHOT_VERSION,
    canonical_serializer_implementation_sha256,
    capture_runtime_snapshot,
    compiler_manifest_reference,
    compiler_manifest_sha256,
    compiler_runtime_snapshot_sha256,
    contract_freeze_v3_sha256,
    derive_compiler_manifest_id,
    derive_instantiation_record_v2_id,
    derive_runtime_snapshot_id,
    domain_sha256,
    instantiation_record_v2_sha256,
    runtime_snapshot_reference,
    validate_compiler_manifest,
    validate_compiler_runtime_snapshot,
    validate_contract_freeze_v3,
    validate_instantiation_record_v2,
    validate_replay_environment,
)
from schemas.contract_compiler import (
    CompilerBlocked,
    build_contract_freeze_v2,
    build_contract_freeze_v3,
    instantiate_contract_v2,
    validate_contract_freeze_v2,
    validate_instantiation_record,
)
from schemas.contract_compiler import (
    validate_compiler_manifest as cc_validate_compiler_manifest,
)
from schemas.contract_compiler import (
    validate_compiler_runtime_snapshot as cc_validate_compiler_runtime_snapshot,
)
from schemas.contract_compiler import (
    validate_contract_freeze_v3 as cc_validate_contract_freeze_v3,
)
from schemas.contract_compiler import (
    validate_instantiation_record_v2 as cc_validate_instantiation_record_v2,
)
from schemas.instantiation_semantics import (
    contract_freeze_v2_sha256,
    validate_contract_freeze_v2_semantics,
    validate_instantiation_record_semantics,
)
from schemas.policy_lifecycle_semantics import schema_errors
from tests.contract.policy_fixtures import NOW, TestTrustContext, make_intent
from tests.contract.snapshot_fixtures import (
    COMPILER_KEYS,
    forge_chain_for_snapshot,
    forge_manifest_for_snapshot,
    freeze_artifacts,
    make_test_only_snapshot,
    mutated_snapshot,
    rehash_manifest,
    rehash_record,
    rehash_snapshot,
    set_path,
)
from tests.contract.test_contract_compiler import (
    _bundle,
    _case_templates,
    _facts,
    _instantiate,
    _job,
    _parameter_schema,
    _precheck,
)

# Historical canonical vectors captured at #448 head 36410187; these MUST NOT change.
OLD_CONTRACT_SHA256 = "475bf99b57adae5ddcbe89b73388e25780ac53662b337201d8be7699635e6909"
OLD_CASESET_V3_SHA256 = "911e70cfdc3675fff422c668c8ab2349b3dba9f39ceaabdb0b7f8cfeec1a8983"
OLD_EXECUTION_SHA256 = "c2a978b1cee90dbfeb0d76336b4ae9e65798cd4bcaed0dbcb28077fe4a4b767e"
OLD_RECORD_ID = "cir_a83f056c595abbc7"
OLD_RECORD_SHA256 = "a83f056c595abbc775375085e9c6dd6c9ca8c9ba670f9dd1d2620979d50f8123"
OLD_FREEZE_SHA256 = "48037d68f0a0a2ef81dbb29fa7056def0638f99c2de66691bbb16b61683b391a"

NEW_SCHEMAS = (SNAPSHOT_SCHEMA, MANIFEST_SCHEMA, RECORD_V2_SCHEMA, FREEZE_V3_SCHEMA)


def _instantiate_v2(policy=None, approval=None, trust=None, **kwargs):
    p, a, t = _bundle()
    policy = policy or p
    approval = approval or a
    trust = trust or t
    return instantiate_contract_v2(
        _job(),
        policy,
        _facts(),
        make_intent(),
        approval_record=approval,
        trust_context=trust,
        now=NOW,
        parameter_schema=_parameter_schema(),
        case_templates=_case_templates(),
        generated_at=kwargs.pop("generated_at", "2026-12-21T00:00:00Z"),
        **kwargs,
    )


def _freeze_v3(output, **kwargs):
    kwargs.setdefault("frozen_at", "2026-12-21T00:00:00Z")
    kwargs.setdefault("trust_context", TestTrustContext())
    kwargs.setdefault("now", NOW)
    return build_contract_freeze_v3(output, _precheck(output), **kwargs)


def _legacy_artifacts(output):
    return {
        **output,
        "oracle_profile": oracle_semantics.get_normative_profile("OracleExitV1", 1),
        "instantiation_record": output["instantiation_record"],
        "contract_bytes": output["contract_bytes"],
        "binary_sha256": output["contract"]["binary_sha256"],
        "case_set_v3_sha256": output["case_set_v3_sha256"],
        "execution_case_set_sha256": output["execution_case_set_sha256"],
        "job_id": output["job_id"],
        "input_request_fingerprint": output["input_request_fingerprint"],
        "user_intent_sha256": output["user_intent_sha256"],
        "deterministic_facts": output["instantiation_record"]["deterministic_facts"],
    }


@pytest.fixture(scope="module")
def v2_outputs():
    return _instantiate_v2()


@pytest.fixture(scope="module")
def v3_freeze(v2_outputs):
    return _freeze_v3(copy.deepcopy(v2_outputs))


def _old_legacy_outputs():
    output = _instantiate()
    precheck = _precheck(output)
    freeze = build_contract_freeze_v2(
        output,
        precheck,
        frozen_at="2026-12-21T00:00:00Z",
        trust_context=TestTrustContext(),
        now=NOW,
    )
    return output, freeze


# ---------------------------------------------------------------------------
# Schemas, historical vectors, legacy rejection
# ---------------------------------------------------------------------------


def test_new_schemas_are_valid_and_snapshot_bound_artifacts_validate(v2_outputs, v3_freeze):
    root = Path(__file__).resolve().parents[2]
    for name in NEW_SCHEMAS:
        schema = json.loads((root / "schemas" / f"{name}.schema.json").read_text("utf-8"))
        Draft202012Validator.check_schema(schema)
    out = v2_outputs
    assert schema_errors(SNAPSHOT_SCHEMA, out["runtime_snapshot"]) == []
    assert schema_errors(MANIFEST_SCHEMA, out["compiler_manifest"]) == []
    assert schema_errors(RECORD_V2_SCHEMA, out["instantiation_record"]) == []
    assert schema_errors(FREEZE_V3_SCHEMA, v3_freeze) == []
    assert validate_compiler_runtime_snapshot(out["runtime_snapshot"]) == []
    assert validate_compiler_manifest(out["compiler_manifest"], out["runtime_snapshot"], out) == []
    assert validate_instantiation_record_v2(out["instantiation_record"], out) == []
    assert (
        validate_contract_freeze_v3(
            v3_freeze, freeze_artifacts(out), TestTrustContext(), NOW
        )
        == []
    )
    # contract_compiler re-exports the same authoritative validators
    assert cc_validate_compiler_runtime_snapshot(out["runtime_snapshot"]) == []
    assert cc_validate_compiler_manifest(
        out["compiler_manifest"], out["runtime_snapshot"], out
    ) == []
    assert cc_validate_instantiation_record_v2(out["instantiation_record"], out) == []
    assert (
        cc_validate_contract_freeze_v3(
            v3_freeze, freeze_artifacts(out), TestTrustContext(), NOW
        )
        == []
    )


def test_old_v1_v2_canonical_vectors_unchanged():
    output, freeze = _old_legacy_outputs()
    assert output["contract_sha256"] == OLD_CONTRACT_SHA256
    assert output["case_set_v3_sha256"] == OLD_CASESET_V3_SHA256
    assert output["execution_case_set_sha256"] == OLD_EXECUTION_SHA256
    record = output["instantiation_record"]
    assert record["schema_version"] == "ContractInstantiationRecordV1"
    assert record["instantiation_record_id"] == OLD_RECORD_ID
    assert output["instantiation_record_sha256"] == OLD_RECORD_SHA256
    assert contract_freeze_v2_sha256(freeze) == OLD_FREEZE_SHA256
    assert "runtime_snapshot" not in record and "compiler_manifest" not in record
    assert "runtime_snapshot" not in freeze and "compiler_manifest" not in freeze
    assert schema_errors("ContractInstantiationRecordV1", record) == []
    assert schema_errors("RepairContractFreezeV2", freeze) == []
    artifacts = _legacy_artifacts(output)
    assert validate_instantiation_record(record, artifacts, output["policy_pack"]) == []
    assert validate_contract_freeze_v2(freeze, artifacts, TestTrustContext(), NOW) == []
    assert validate_instantiation_record_semantics(record, artifacts) == []
    assert validate_contract_freeze_v2_semantics(freeze, artifacts, TestTrustContext(), NOW) == []


def test_legacy_v1_record_and_v2_freeze_rejected_by_authoritative_path():
    legacy, legacy_freeze = _old_legacy_outputs()
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            legacy,
            _precheck(legacy),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(),
            now=NOW,
        )
    assert "authoritative_instantiation_record_v2_required" in exc.value.reason_codes
    assert "legacy_v1_record_rejected" in exc.value.reason_codes
    record_errors = validate_instantiation_record_v2(
        legacy["instantiation_record"], _legacy_artifacts(legacy)
    )
    assert "instantiation_record_v2_required" in record_errors
    assert "legacy_v1_record_rejected" in record_errors
    freeze_errors = validate_contract_freeze_v3(
        legacy_freeze, _legacy_artifacts(legacy), TestTrustContext(), NOW
    )
    assert "freeze_v3_required" in freeze_errors
    assert "legacy_v2_freeze_rejected" in freeze_errors
    # New V2/V3 artifacts are rejected by the historical validators (no silent downgrade).
    out = _instantiate_v2()
    freeze = _freeze_v3(copy.deepcopy(out))
    assert validate_instantiation_record_semantics(out["instantiation_record"]) != []
    assert validate_contract_freeze_v2_semantics(freeze, None) != []


# ---------------------------------------------------------------------------
# Snapshot determinism, completeness, hash domains, injection surface
# ---------------------------------------------------------------------------


def test_snapshot_deterministic_and_non_hashed_metadata_excluded():
    first = capture_runtime_snapshot()
    second = capture_runtime_snapshot()
    assert first["hashed_fields"] == second["hashed_fields"]
    assert first["snapshot_sha256"] == second["snapshot_sha256"]
    assert first["snapshot_id"] == second["snapshot_id"]
    mutated = copy.deepcopy(first)
    mutated["non_hashed_metadata"]["captured_at_utc"] = "2030-01-01T00:00:00Z"
    mutated["non_hashed_metadata"]["host_platform_release"] = "9.9.9"
    assert compiler_runtime_snapshot_sha256(mutated) == first["snapshot_sha256"]
    assert derive_runtime_snapshot_id(mutated) == first["snapshot_id"]
    assert validate_compiler_runtime_snapshot(mutated) == []
    assert "captured_at_utc" not in first["hashed_fields"]


def test_instantiate_and_freeze_deterministic_with_timestamps_excluded():
    out1 = _instantiate_v2(generated_at="2026-12-21T00:00:00Z")
    out2 = _instantiate_v2(generated_at="2030-01-01T00:00:00Z")
    for key in (
        "runtime_snapshot_sha256",
        "compiler_manifest_sha256",
        "instantiation_record_sha256",
        "contract_sha256",
        "case_set_v3_sha256",
        "execution_case_set_sha256",
    ):
        assert out1[key] == out2[key], key
    assert out1["runtime_snapshot"]["snapshot_id"] == out2["runtime_snapshot"]["snapshot_id"]
    assert out1["compiler_manifest"]["manifest_id"] == out2["compiler_manifest"]["manifest_id"]
    assert (
        out1["instantiation_record"]["instantiation_record_id"]
        == out2["instantiation_record"]["instantiation_record_id"]
    )
    freeze1 = _freeze_v3(copy.deepcopy(out1), frozen_at="2026-12-21T00:00:00Z")
    freeze2 = _freeze_v3(copy.deepcopy(out2), frozen_at="2031-01-01T00:00:00Z")
    assert contract_freeze_v3_sha256(freeze1) == contract_freeze_v3_sha256(freeze2)
    assert freeze1["runtime_snapshot"] == runtime_snapshot_reference(
        out1["runtime_snapshot"]
    )
    assert freeze1["compiler_manifest"] == compiler_manifest_reference(
        out1["compiler_manifest"]
    )
    assert (
        freeze1["policy_authorization"]["instantiation_record_sha256"]
        == out1["instantiation_record_sha256"]
    )


def test_snapshot_binds_real_environment_and_all_required_fields():
    snapshot = capture_runtime_snapshot()
    hashed = snapshot["hashed_fields"]
    assert set(hashed) == {
        "capture_source",
        "python",
        "host",
        "target",
        "toolchain",
        "dependencies",
        "canonical_serializer",
        "schema_bundle",
        "compiler",
    }
    assert hashed["capture_source"] == "production_environment"
    python_block = hashed["python"]
    assert python_block["implementation"] == sys.implementation.name.lower() == "cpython"
    assert python_block["version"] == platform.python_version()
    assert python_block["abi_tag"] == sysconfig.get_config_var("SOABI")
    assert python_block["cache_tag"] == sys.implementation.cache_tag
    host = hashed["host"]
    assert host["os"] in ("darwin", "linux")
    assert host["arch"] in ("aarch64", "x86_64")
    assert host["output_dependency"] == "none_pure_python_schema_compiler"
    target = hashed["target"]
    assert target["selection"] == "documented_host_default"
    assert target["os"] == host["os"]
    assert target["arch"] == host["arch"]
    assert target["abi"] == cr.TARGET_ABI_BY_PLATFORM[(host["os"], host["arch"])]
    assert target["output_dependency"] == "none_pure_python_schema_compiler"
    toolchain = hashed["toolchain"]
    assert toolchain == {
        "applicable": False,
        "reason": "pure_python_schema_compiler_no_native_toolchain",
        "name": None,
        "version": None,
        "target": None,
        "flags": [],
    }
    dependencies = hashed["dependencies"]
    assert dependencies["lockfile"]["path"] == "requirements.txt"
    lockfile = (cr.REPO_ROOT / "requirements.txt").read_bytes()
    assert dependencies["lockfile"]["sha256"] == hashlib.sha256(lockfile).hexdigest()
    assert [pkg["name"] for pkg in dependencies["packages"]] == list(CRITICAL_DEPENDENCIES)
    for pkg in dependencies["packages"]:
        assert pkg["version"] == importlib_metadata.version(pkg["name"])
        assert pkg["source"] in cr.KNOWN_DEPENDENCY_SOURCES
    assert "jsonschema" in {pkg["name"] for pkg in dependencies["packages"]}
    serializer = hashed["canonical_serializer"]
    assert serializer["id"] == CANONICAL_JSON_ID
    assert serializer["version"] == CANONICAL_JSON_VERSION
    assert serializer["domain_separation"] == CANONICAL_DOMAIN_SEPARATION
    assert serializer["implementation_sha256"] == canonical_serializer_implementation_sha256()
    bundle = hashed["schema_bundle"]
    assert bundle["bundle_version"] == SCHEMA_BUNDLE_VERSION
    actual_entries = [
        (entry["name"], entry["version"], entry["file"]) for entry in bundle["schemas"]
    ]
    assert actual_entries == list(SCHEMA_BUNDLE_ENTRIES)
    for entry in bundle["schemas"]:
        data = (cr.REPO_ROOT / entry["file"]).read_bytes()
        assert entry["sha256"] == hashlib.sha256(data).hexdigest()
    assert bundle["bundle_sha256"] == domain_sha256(
        "ContractSchemaBundleV1",
        {"bundle_version": bundle["bundle_version"], "schemas": bundle["schemas"]},
    )
    compiler = hashed["compiler"]
    assert compiler["compiler_id"] == COMPILER_ID == "bdre.contract_compiler"
    assert compiler["version"] == COMPILER_VERSION_V2 == "contract-compiler-v2"
    assert compiler["rule_set_version"] == RULE_SET_VERSION_V2 == "policy-rules-v1"
    assert compiler["manifest_version"] == MANIFEST_VERSION == "compiler-manifest-v1"
    assert [item["path"] for item in compiler["implementation_files"]] == list(
        COMPILER_IMPLEMENTATION_FILES
    )
    for item in compiler["implementation_files"]:
        data = (cr.REPO_ROOT / item["path"]).read_bytes()
        assert item["sha256"] == hashlib.sha256(data).hexdigest()
    assert compiler["implementation_sha256"] == domain_sha256(
        "CompilerImplementationV1", {"files": compiler["implementation_files"]}
    )
    metadata = snapshot["non_hashed_metadata"]
    assert metadata["classification"] == "non_semantic_display_only"
    assert metadata["host_platform_release"]
    assert snapshot["snapshot_sha256"] == domain_sha256(
        SNAPSHOT_SCHEMA,
        {
            "schema_version": SNAPSHOT_SCHEMA,
            "snapshot_version": SNAPSHOT_VERSION,
            "hashed_fields": hashed,
        },
    )
    serialized = json.dumps(snapshot, sort_keys=True)
    assert "/Users/" not in serialized
    assert "/home/" not in serialized
    assert "/tmp/" not in serialized
    assert str(Path.home()) not in serialized
    for env_key in ("HOME", "USER", "PWD", "GITHUB_TOKEN"):
        value = os.environ.get(env_key)
        if value and len(value) > 3:
            assert value not in serialized
    assert cr._FORBIDDEN_CONTENT_RE.search(serialized) is None


def test_hash_domains_are_separated_and_serializer_bound(v2_outputs, v3_freeze):
    out = v2_outputs
    snapshot = out["runtime_snapshot"]
    manifest = out["compiler_manifest"]
    record = out["instantiation_record"]
    bare_snapshot = hashlib.sha256(
        cr.canonical_json(snapshot["hashed_fields"]).encode("utf-8")
    ).hexdigest()
    assert snapshot["snapshot_sha256"] != bare_snapshot
    assert snapshot["snapshot_sha256"] == compiler_runtime_snapshot_sha256(snapshot)
    assert snapshot["snapshot_id"] == "crs_" + snapshot["snapshot_sha256"][:16]
    assert manifest["manifest_sha256"] == domain_sha256(
        MANIFEST_SCHEMA,
        {
            "schema_version": manifest["schema_version"],
            "manifest_version": manifest["manifest_version"],
            "compiler": manifest["compiler"],
            "runtime_snapshot": manifest["runtime_snapshot"],
            "input_bindings": manifest["input_bindings"],
            "output_bindings": manifest["output_bindings"],
        },
    )
    assert manifest["manifest_id"] == "cm_" + manifest["manifest_sha256"][:16]
    assert record["instantiation_record_id"] == "cir2_" + (
        instantiation_record_v2_sha256(record)[:16]
    )
    assert derive_instantiation_record_v2_id(record) == record["instantiation_record_id"]
    normalized = copy.deepcopy(v3_freeze)
    normalized["freeze"]["frozen_at"] = "1970-01-01T00:00:00Z"
    assert contract_freeze_v3_sha256(v3_freeze) == domain_sha256(
        FREEZE_V3_SCHEMA, normalized
    )
    domains = (
        "CompilerRuntimeSnapshotV1",
        "CompilerManifestV1",
        "ContractInstantiationRecordV2",
        "RepairContractFreezeV3",
        "ContractSchemaBundleV1",
        "CompilerImplementationV1",
        "CanonicalSerializerImplementationV1",
    )
    assert len({domain_sha256(domain, {"probe": 1}) for domain in domains}) == len(domains)
    assert compiler_manifest_sha256(manifest) == manifest["manifest_sha256"]
    assert derive_compiler_manifest_id(manifest) == manifest["manifest_id"]


def test_production_builders_have_no_environment_injection_parameters():
    capture_sig = inspect.signature(capture_runtime_snapshot)
    assert list(capture_sig.parameters) == ["target"]
    assert capture_sig.parameters["target"].default is None
    forbidden = {
        "runtime_snapshot",
        "snapshot",
        "environment",
        "python_version",
        "dependencies",
        "schema_bundle",
        "compiler_manifest",
        "capture_source",
        "overrides",
    }
    v2_sig = inspect.signature(instantiate_contract_v2)
    assert forbidden.isdisjoint(set(v2_sig.parameters))
    assert "target" in v2_sig.parameters
    freeze_sig = inspect.signature(build_contract_freeze_v3)
    assert forbidden.isdisjoint(set(freeze_sig.parameters))
    assert "target" not in freeze_sig.parameters
    assert not [
        name
        for name in dir(cr)
        if ("test_only" in name or "override" in name) and callable(getattr(cr, name))
    ]


def test_explicit_target_accepted_and_changes_chain_hashes(v2_outputs):
    out = v2_outputs
    explicit_target = {"os": "linux", "arch": "x86_64", "abi": "sysv-amd64"}
    out_explicit = _instantiate_v2(target=explicit_target)
    snapshot = out_explicit["runtime_snapshot"]
    target = snapshot["hashed_fields"]["target"]
    assert target["selection"] == "explicit_target"
    assert (target["os"], target["arch"], target["abi"]) == (
        explicit_target["os"],
        explicit_target["arch"],
        explicit_target["abi"],
    )
    assert snapshot["hashed_fields"]["host"] == out["runtime_snapshot"]["hashed_fields"]["host"]
    assert snapshot["snapshot_sha256"] != out["runtime_snapshot"]["snapshot_sha256"]
    assert (
        out_explicit["compiler_manifest"]["manifest_sha256"]
        != out["compiler_manifest"]["manifest_sha256"]
    )
    assert out_explicit["instantiation_record_sha256"] != out["instantiation_record_sha256"]
    assert validate_compiler_runtime_snapshot(snapshot) == []
    assert (
        validate_instantiation_record_v2(out_explicit["instantiation_record"], out_explicit)
        == []
    )
    freeze_explicit = _freeze_v3(copy.deepcopy(out_explicit))
    assert (
        validate_contract_freeze_v3(
            freeze_explicit, freeze_artifacts(out_explicit), TestTrustContext(), NOW
        )
        == []
    )
    freeze_default = _freeze_v3(copy.deepcopy(out))
    assert contract_freeze_v3_sha256(freeze_explicit) != contract_freeze_v3_sha256(freeze_default)
    with pytest.raises(cr.RuntimeSnapshotError) as exc:
        capture_runtime_snapshot(
            target={"os": "darwin", "arch": "x86_64", "abi": "sysv-amd64"}
        )
    assert "runtime_snapshot_target_invalid" in exc.value.reason_codes
    with pytest.raises(cr.RuntimeSnapshotError) as exc:
        capture_runtime_snapshot(
            target={
                "os": "linux",
                "arch": "x86_64",
                "abi": "sysv-amd64",
                "selection": "documented_host_default",
            }
        )
    assert "runtime_snapshot_target_invalid" in exc.value.reason_codes
    with pytest.raises(CompilerBlocked) as exc:
        _instantiate_v2(target={"os": "linux", "arch": "aarch64", "abi": "aarch64-linux"})
    assert "target_arch_facts_mismatch" in exc.value.reason_codes
    with pytest.raises(CompilerBlocked) as exc:
        _instantiate_v2(target={"os": "linux", "arch": "x86_64", "abi": "aarch64-linux"})
    assert "runtime_snapshot_target_invalid" in exc.value.reason_codes


# ---------------------------------------------------------------------------
# Snapshot negative cases: missing fields, drift, unknown versions, malicious
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "drop_path_value",
    [
        "hashed_fields.capture_source",
        "hashed_fields.python",
        "hashed_fields.python.version",
        "hashed_fields.python.abi_tag",
        "hashed_fields.python.cache_tag",
        "hashed_fields.host",
        "hashed_fields.host.os",
        "hashed_fields.target",
        "hashed_fields.target.abi",
        "hashed_fields.target.selection",
        "hashed_fields.toolchain",
        "hashed_fields.toolchain.reason",
        "hashed_fields.dependencies",
        "hashed_fields.dependencies.lockfile",
        "hashed_fields.dependencies.lockfile.sha256",
        "hashed_fields.canonical_serializer",
        "hashed_fields.canonical_serializer.id",
        "hashed_fields.canonical_serializer.implementation_sha256",
        "hashed_fields.schema_bundle",
        "hashed_fields.schema_bundle.bundle_sha256",
        "hashed_fields.schema_bundle.schemas",
        "hashed_fields.compiler",
        "hashed_fields.compiler.version",
        "hashed_fields.compiler.implementation_sha256",
        "hashed_fields.compiler.implementation_files",
        "non_hashed_metadata",
        "non_hashed_metadata.captured_at_utc",
        "non_hashed_metadata.classification",
    ],
)
def test_snapshot_required_field_drops_fail_closed(v2_outputs, drop_path_value):
    snapshot = mutated_snapshot(v2_outputs["runtime_snapshot"], drops=(drop_path_value,))
    errors = validate_compiler_runtime_snapshot(snapshot)
    assert errors
    assert any(error.startswith("schema:") for error in errors)


def test_snapshot_missing_hash_id_and_nested_fields_fail_closed(v2_outputs):
    base = v2_outputs["runtime_snapshot"]
    snapshot = copy.deepcopy(base)
    snapshot.pop("snapshot_sha256")
    assert validate_compiler_runtime_snapshot(snapshot)
    snapshot = copy.deepcopy(base)
    snapshot.pop("snapshot_id")
    assert validate_compiler_runtime_snapshot(snapshot)
    snapshot = copy.deepcopy(base)
    snapshot["hashed_fields"]["schema_bundle"]["schemas"][0].pop("sha256")
    rehash_snapshot(snapshot)
    assert validate_compiler_runtime_snapshot(snapshot)
    snapshot = copy.deepcopy(base)
    snapshot["hashed_fields"]["dependencies"]["packages"][0].pop("version")
    rehash_snapshot(snapshot)
    assert validate_compiler_runtime_snapshot(snapshot)
    snapshot = copy.deepcopy(base)
    snapshot["hashed_fields"]["compiler"]["implementation_files"][0].pop("path")
    rehash_snapshot(snapshot)
    assert validate_compiler_runtime_snapshot(snapshot)
    snapshot = copy.deepcopy(base)
    snapshot["non_hashed_metadata"]["captured_at_utc"] = "not-a-timestamp"
    rehash_snapshot(snapshot)
    assert "runtime_snapshot_captured_at_invalid" in validate_compiler_runtime_snapshot(
        snapshot
    )
    snapshot = copy.deepcopy(base)
    snapshot["hashed_fields"]["capture_source"] = "test_only_injection"
    rehash_snapshot(snapshot)
    assert "runtime_snapshot_capture_source_not_production" in (
        validate_compiler_runtime_snapshot(snapshot)
    )


def _other_host_os(snapshot):
    return "linux" if snapshot["hashed_fields"]["host"]["os"] == "darwin" else "darwin"


def _other_host_arch(snapshot):
    return "x86_64" if snapshot["hashed_fields"]["host"]["arch"] == "aarch64" else "aarch64"


def _other_valid_target(snapshot):
    host = snapshot["hashed_fields"]["host"]
    if host["os"] == "darwin":
        return {"os": "linux", "arch": "x86_64", "abi": "sysv-amd64"}
    return {"os": "darwin", "arch": "aarch64", "abi": "darwin-arm64"}


def _set_dependency(snapshot, name, key, value):
    for pkg in snapshot["hashed_fields"]["dependencies"]["packages"]:
        if pkg["name"] == name:
            pkg[key] = value


def _reverse_dependencies(snapshot):
    snapshot["hashed_fields"]["dependencies"]["packages"].reverse()


def _duplicate_dependency(snapshot):
    packages = snapshot["hashed_fields"]["dependencies"]["packages"]
    packages[0] = copy.deepcopy(packages[1])
    packages[0]["version"] = "0.0.0"


def _mutate_target(snapshot):
    other = _other_valid_target(snapshot)
    snapshot["hashed_fields"]["target"] = {
        "selection": "documented_host_default",
        "os": other["os"],
        "arch": other["arch"],
        "abi": other["abi"],
        "output_dependency": "none_pure_python_schema_compiler",
    }


def _mutate_schema_entry_version(snapshot):
    snapshot["hashed_fields"]["schema_bundle"]["schemas"][0]["version"] = 2


def _mutate_schema_entry_sha(snapshot):
    snapshot["hashed_fields"]["schema_bundle"]["schemas"][0]["sha256"] = "0" * 64


def _mutate_impl_file_sha(snapshot):
    snapshot["hashed_fields"]["compiler"]["implementation_files"][0]["sha256"] = "0" * 64


def _swap_impl_files(snapshot):
    files = snapshot["hashed_fields"]["compiler"]["implementation_files"]
    files[0], files[1] = files[1], files[0]


def _toolchain_applicable_true(snapshot):
    snapshot["hashed_fields"]["toolchain"] = {
        "applicable": True,
        "reason": None,
        "name": "gcc",
        "version": "13.2.0",
        "target": "x86_64-linux-gnu",
        "flags": ["-O2"],
    }


def _invalid_target(snapshot):
    snapshot["hashed_fields"]["target"] = {
        "selection": "documented_host_default",
        "os": "darwin",
        "arch": "x86_64",
        "abi": "sysv-amd64",
        "output_dependency": "none_pure_python_schema_compiler",
    }


DIFF_MATRIX = [
    pytest.param(
        lambda s: set_path(s, "hashed_fields.python.version", "3.99.0"),
        "runtime_snapshot_environment_mismatch:python.version",
        True,
        id="python-version",
    ),
    pytest.param(
        lambda s: set_path(s, "hashed_fields.python.abi_tag", "cpython-999-x"),
        "runtime_snapshot_environment_mismatch:python.abi_tag",
        True,
        id="python-abi",
    ),
    pytest.param(
        lambda s: set_path(s, "hashed_fields.python.cache_tag", "cpython-999"),
        "runtime_snapshot_environment_mismatch:python.cache_tag",
        True,
        id="python-cache-tag",
    ),
    pytest.param(
        lambda s: set_path(s, "hashed_fields.host.os", _other_host_os(s)),
        "runtime_snapshot_environment_mismatch:host.os",
        True,
        id="host-os",
    ),
    pytest.param(
        lambda s: set_path(s, "hashed_fields.host.arch", _other_host_arch(s)),
        "runtime_snapshot_environment_mismatch:host.arch",
        True,
        id="host-arch",
    ),
    pytest.param(
        _mutate_target,
        "runtime_snapshot_environment_mismatch:target.os",
        True,
        id="target-host-default",
    ),
    pytest.param(
        _invalid_target,
        "runtime_snapshot_target_invalid",
        True,
        id="target-invalid",
    ),
    pytest.param(
        _toolchain_applicable_true,
        "runtime_snapshot_toolchain_invalid",
        True,
        id="toolchain-applicable-true",
    ),
    pytest.param(
        lambda s: _set_dependency(s, "jsonschema", "version", "9.9.9"),
        "runtime_snapshot_environment_mismatch:dependencies.packages.jsonschema.version",
        True,
        id="dependency-version",
    ),
    pytest.param(
        lambda s: _set_dependency(s, "jsonschema", "source", "conda"),
        "runtime_snapshot_environment_mismatch:dependencies.packages.jsonschema.source",
        True,
        id="dependency-source",
    ),
    pytest.param(
        _reverse_dependencies,
        "runtime_snapshot_dependency_set_or_order_invalid",
        False,
        id="dependency-order",
    ),
    pytest.param(
        _duplicate_dependency,
        "runtime_snapshot_dependency_duplicate",
        True,
        id="dependency-duplicate",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.dependencies.lockfile.sha256", "0" * 64
        ),
        "runtime_snapshot_environment_mismatch:dependencies.lockfile.sha256",
        True,
        id="lockfile-digest",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.canonical_serializer.implementation_sha256", "0" * 64
        ),
        "runtime_snapshot_environment_mismatch:canonical_serializer.implementation_sha256",
        True,
        id="serializer-implementation",
    ),
    pytest.param(
        _mutate_schema_entry_sha,
        "runtime_snapshot_schema_bundle_hash_mismatch",
        True,
        id="schema-entry-sha",
    ),
    pytest.param(
        _mutate_schema_entry_version,
        "runtime_snapshot_schema_bundle_invalid",
        True,
        id="schema-entry-version",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.schema_bundle.bundle_version", "contract-schema-bundle-v9"
        ),
        "runtime_snapshot_schema_bundle_version_unknown",
        True,
        id="schema-bundle-version",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.compiler.version", "contract-compiler-v9"
        ),
        "runtime_snapshot_compiler_version_unknown",
        True,
        id="compiler-version",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.compiler.rule_set_version", "policy-rules-v9"
        ),
        "runtime_snapshot_rule_set_version_unknown",
        True,
        id="rule-set-version",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.compiler.manifest_version", "compiler-manifest-v9"
        ),
        "runtime_snapshot_manifest_version_unknown",
        True,
        id="manifest-version",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.compiler.implementation_sha256", "0" * 64
        ),
        "runtime_snapshot_compiler_implementation_hash_mismatch",
        True,
        id="compiler-implementation",
    ),
    pytest.param(
        _mutate_impl_file_sha,
        "runtime_snapshot_compiler_implementation_hash_mismatch",
        True,
        id="compiler-implementation-file-sha",
    ),
    pytest.param(
        _swap_impl_files,
        "runtime_snapshot_compiler_implementation_files_invalid",
        True,
        id="compiler-implementation-file-order",
    ),
    pytest.param(
        lambda s: set_path(s, "schema_version", "CompilerRuntimeSnapshotV2"),
        "runtime_snapshot_schema_version_unsupported",
        False,
        id="snapshot-schema-version",
    ),
    pytest.param(
        lambda s: set_path(s, "snapshot_version", 2),
        "runtime_snapshot_format_version_unsupported",
        False,
        id="snapshot-format-version",
    ),
]


@pytest.mark.parametrize("mutate,expected,expect_env_mismatch", DIFF_MATRIX)
def test_snapshot_drift_and_unknown_versions_fail_closed(
    v2_outputs, mutate, expected, expect_env_mismatch
):
    snapshot = copy.deepcopy(v2_outputs["runtime_snapshot"])
    mutate(snapshot)
    rehash_snapshot(snapshot)
    errors = validate_compiler_runtime_snapshot(snapshot)
    assert any(expected in error for error in errors), (expected, errors[:5])
    assert ("environment_mismatch" in errors) == expect_env_mismatch, errors[:5]
    if expect_env_mismatch:
        replay_errors = validate_replay_environment(snapshot)
        assert "environment_mismatch" in replay_errors
        assert any(expected in error for error in replay_errors)


def test_snapshot_schema_only_rejections(v2_outputs):
    base = v2_outputs["runtime_snapshot"]
    cases = [
        ("hashed_fields.python.implementation", "pypy"),
        ("hashed_fields.canonical_serializer.id", "other-serializer"),
        ("hashed_fields.canonical_serializer.version", "9"),
        ("hashed_fields.canonical_serializer.domain_separation", "other-domain"),
        ("hashed_fields.dependencies.packages.unknown", None),
    ]
    for path, value in cases[:4]:
        snapshot = copy.deepcopy(base)
        set_path(snapshot, path, value)
        rehash_snapshot(snapshot)
        errors = validate_compiler_runtime_snapshot(snapshot)
        assert errors and any(error.startswith("schema:") for error in errors), (path, errors)
    snapshot = copy.deepcopy(base)
    packages = snapshot["hashed_fields"]["dependencies"]["packages"]
    packages[0]["name"] = "unknown-package"
    rehash_snapshot(snapshot)
    assert any(
        error.startswith("schema:") for error in validate_compiler_runtime_snapshot(snapshot)
    )
    snapshot = copy.deepcopy(base)
    packages = snapshot["hashed_fields"]["dependencies"]["packages"]
    packages[0]["source"] = "other-source"
    rehash_snapshot(snapshot)
    assert any(
        error.startswith("schema:") for error in validate_compiler_runtime_snapshot(snapshot)
    )
    snapshot = copy.deepcopy(base)
    packages = snapshot["hashed_fields"]["dependencies"]["packages"]
    packages[0]["version"] = ""
    rehash_snapshot(snapshot)
    assert any(
        error.startswith("schema:") for error in validate_compiler_runtime_snapshot(snapshot)
    )


def test_snapshot_hash_and_id_mismatch_detected(v2_outputs):
    base = v2_outputs["runtime_snapshot"]
    snapshot = copy.deepcopy(base)
    snapshot["snapshot_sha256"] = "0" * 64
    assert "runtime_snapshot_hash_mismatch" in validate_compiler_runtime_snapshot(snapshot)
    snapshot = copy.deepcopy(base)
    snapshot["snapshot_id"] = "crs_0000000000000000"
    assert "runtime_snapshot_id_mismatch" in validate_compiler_runtime_snapshot(snapshot)
    snapshot = copy.deepcopy(base)
    snapshot["snapshot_sha256"] = "0" * 64
    snapshot["snapshot_id"] = "crs_0000000000000000"
    errors = validate_compiler_runtime_snapshot(snapshot)
    assert "runtime_snapshot_hash_mismatch" in errors
    assert "runtime_snapshot_id_mismatch" in errors


def test_toolchain_explicit_not_applicable_required(v2_outputs):
    base = v2_outputs["runtime_snapshot"]
    toolchain = base["hashed_fields"]["toolchain"]
    assert toolchain["applicable"] is False
    assert toolchain["reason"] == "pure_python_schema_compiler_no_native_toolchain"
    snapshot = mutated_snapshot(base, drops=("hashed_fields.toolchain.reason",))
    assert validate_compiler_runtime_snapshot(snapshot)
    snapshot = copy.deepcopy(base)
    snapshot["hashed_fields"]["toolchain"]["applicable"] = True
    rehash_snapshot(snapshot)
    assert validate_compiler_runtime_snapshot(snapshot)


# ---------------------------------------------------------------------------
# Manifest / record / freeze binding negatives
# ---------------------------------------------------------------------------


def test_manifest_validation_and_binding_mismatches(v2_outputs):
    out = v2_outputs
    snapshot = out["runtime_snapshot"]
    manifest = out["compiler_manifest"]
    assert validate_compiler_manifest(manifest, snapshot, out) == []
    assert manifest["compiler"] == {
        key: snapshot["hashed_fields"]["compiler"][key] for key in COMPILER_KEYS
    }
    assert manifest["runtime_snapshot"] == runtime_snapshot_reference(snapshot)
    errors = validate_compiler_manifest(manifest, None, out)
    assert "runtime_snapshot_missing" in errors
    errors = validate_compiler_manifest(manifest, snapshot, None)
    assert "compiler_manifest_artifacts_missing" in errors
    tampered = copy.deepcopy(manifest)
    tampered.pop("runtime_snapshot")
    errors = validate_compiler_manifest(tampered, snapshot, out)
    assert "runtime_snapshot_missing" in errors
    assert any(error.startswith("schema:") for error in errors)
    tampered = copy.deepcopy(manifest)
    tampered["manifest_sha256"] = "0" * 64
    assert "compiler_manifest_hash_mismatch" in validate_compiler_manifest(
        tampered, snapshot, out
    )
    tampered = copy.deepcopy(manifest)
    tampered["manifest_id"] = "cm_0000000000000000"
    assert "compiler_manifest_id_mismatch" in validate_compiler_manifest(
        tampered, snapshot, out
    )
    tampered = copy.deepcopy(manifest)
    tampered["audit"]["generated_at"] = "not-a-time"
    rehash_manifest(tampered)
    assert "compiler_manifest_generated_at_invalid" in validate_compiler_manifest(
        tampered, snapshot, out
    )
    for field, value in (
        ("job_id", "tsk_other"),
        ("binary_sha256", "0" * 64),
        ("input_request_fingerprint", "0" * 64),
        ("user_intent_sha256", "0" * 64),
        ("deterministic_facts_sha256", "0" * 64),
        ("policy_id", "rpp_ffffffffffffffff"),
        ("policy_version", 2),
        ("policy_sha256", "0" * 64),
        ("approval_record_sha256", "0" * 64),
        ("parameter_schema_sha256", "0" * 64),
        ("case_templates_sha256", "0" * 64),
    ):
        tampered = copy.deepcopy(manifest)
        tampered["input_bindings"][field] = value
        rehash_manifest(tampered)
        errors = validate_compiler_manifest(tampered, snapshot, out)
        assert f"compiler_manifest_input_binding_mismatch:{field}" in errors, field
    for field in ("contract_sha256", "case_set_v3_sha256", "execution_case_set_sha256"):
        tampered = copy.deepcopy(manifest)
        tampered["output_bindings"][field] = "0" * 64
        rehash_manifest(tampered)
        errors = validate_compiler_manifest(tampered, snapshot, out)
        assert f"compiler_manifest_output_binding_mismatch:{field}" in errors, field
    other_snapshot = capture_runtime_snapshot(
        target={"os": "linux", "arch": "x86_64", "abi": "sysv-amd64"}
    )
    tampered = copy.deepcopy(manifest)
    tampered["runtime_snapshot"] = runtime_snapshot_reference(other_snapshot)
    rehash_manifest(tampered)
    errors = validate_compiler_manifest(tampered, snapshot, out)
    assert "compiler_manifest_snapshot_ref_mismatch" in errors
    tampered = copy.deepcopy(manifest)
    tampered["compiler"]["implementation_sha256"] = "0" * 64
    rehash_manifest(tampered)
    errors = validate_compiler_manifest(tampered, snapshot, out)
    assert "compiler_manifest_compiler_mismatch:implementation_sha256" in errors
    assert "compiler_manifest_snapshot_compiler_mismatch:implementation_sha256" in errors
    tampered = copy.deepcopy(manifest)
    tampered["compiler"]["version"] = "contract-compiler-v1"
    rehash_manifest(tampered)
    errors = validate_compiler_manifest(tampered, snapshot, out)
    assert "compiler_manifest_compiler_version_unknown" in errors
    assert "compiler_manifest_compiler_mismatch:version" in errors
    tampered = copy.deepcopy(manifest)
    tampered["manifest_version"] = "compiler-manifest-v9"
    tampered["compiler"]["manifest_version"] = "compiler-manifest-v9"
    rehash_manifest(tampered)
    errors = validate_compiler_manifest(tampered, snapshot, out)
    assert "compiler_manifest_version_unknown" in errors
    assert "compiler_manifest_manifest_version_unknown" in errors
    tampered = copy.deepcopy(manifest)
    tampered["compiler"]["manifest_version"] = "compiler-manifest-v9"
    rehash_manifest(tampered)
    errors = validate_compiler_manifest(tampered, snapshot, out)
    assert "compiler_manifest_self_version_mismatch" in errors
    tampered = copy.deepcopy(manifest)
    tampered["input_bindings"]["job_id"] = "ghp_abcdefghijklmnop"
    rehash_manifest(tampered)
    errors = validate_compiler_manifest(tampered, snapshot, out)
    assert any(e.startswith("compiler_manifest_forbidden_content:") for e in errors)
    artifacts_missing = dict(out)
    artifacts_missing.pop("contract_bytes")
    errors = validate_compiler_manifest(manifest, snapshot, artifacts_missing)
    assert "compiler_manifest_artifacts_missing:contract_bytes" in errors
    artifacts_changed = dict(out)
    artifacts_changed["contract_bytes"] = out["contract_bytes"] + b"x"
    errors = validate_compiler_manifest(manifest, snapshot, artifacts_changed)
    assert "compiler_manifest_output_binding_mismatch:contract_sha256" in errors


def test_record_v2_validation_and_binding_mismatches(v2_outputs):
    out = v2_outputs
    snapshot = out["runtime_snapshot"]
    manifest = out["compiler_manifest"]
    record = out["instantiation_record"]
    assert validate_instantiation_record_v2(record, out) == []
    assert record["runtime_snapshot"] == runtime_snapshot_reference(snapshot)
    assert record["compiler_manifest"] == compiler_manifest_reference(manifest)
    assert record["compiler"] == {
        key: snapshot["hashed_fields"]["compiler"][key] for key in COMPILER_KEYS
    }
    for field, code in (
        ("runtime_snapshot", "runtime_snapshot_missing"),
        ("compiler_manifest", "compiler_manifest_missing"),
    ):
        tampered = copy.deepcopy(record)
        tampered.pop(field)
        errors = validate_instantiation_record_v2(tampered, out)
        assert code in errors
        assert any(error.startswith("schema:") for error in errors)
    tampered = copy.deepcopy(record)
    tampered["instantiation_record_id"] = "cir2_0000000000000000"
    assert "instantiation_record_id_mismatch" in validate_instantiation_record_v2(
        tampered, out
    )
    tampered = copy.deepcopy(record)
    tampered["runtime_snapshot"]["snapshot_sha256"] = "0" * 64
    rehash_record(tampered)
    assert "instantiation_record_snapshot_ref_mismatch" in validate_instantiation_record_v2(
        tampered, out
    )
    tampered = copy.deepcopy(record)
    tampered["compiler_manifest"]["manifest_sha256"] = "0" * 64
    rehash_record(tampered)
    assert "instantiation_record_manifest_ref_mismatch" in validate_instantiation_record_v2(
        tampered, out
    )
    tampered = copy.deepcopy(record)
    tampered["compiler"]["implementation_sha256"] = "0" * 64
    rehash_record(tampered)
    errors = validate_instantiation_record_v2(tampered, out)
    assert "instantiation_record_compiler_mismatch:implementation_sha256" in errors
    assert "instantiation_record_snapshot_compiler_mismatch:implementation_sha256" in errors
    assert "instantiation_record_manifest_compiler_mismatch:implementation_sha256" in errors
    tampered = copy.deepcopy(record)
    tampered["compiler"]["version"] = "contract-compiler-v1"
    rehash_record(tampered)
    errors = validate_instantiation_record_v2(tampered, out)
    assert "instantiation_record_compiler_version_unknown" in errors
    assert "instantiation_record_compiler_mismatch:version" in errors
    tampered = copy.deepcopy(record)
    tampered["contract_sha256"] = "0" * 64
    rehash_record(tampered)
    errors = validate_instantiation_record_v2(tampered, out)
    assert "contract_sha256_mismatch" in errors
    assert "instantiation_record_output_hashes_mismatch" in errors
    tampered = copy.deepcopy(record)
    tampered["input_hashes"]["parameter_schema_sha256"] = "0" * 64
    rehash_record(tampered)
    errors = validate_instantiation_record_v2(tampered, out)
    assert "input_hashes_parameter_schema_sha256_mismatch" in errors
    tampered = copy.deepcopy(record)
    tampered["input_hashes"]["binary_sha256"] = "0" * 64
    rehash_record(tampered)
    errors = validate_instantiation_record_v2(tampered, out)
    assert "instantiation_record_input_hashes_mismatch" in errors
    tampered = copy.deepcopy(record)
    tampered["output_hashes"]["contract_sha256"] = "0" * 64
    rehash_record(tampered)
    assert "instantiation_record_output_hashes_mismatch" in validate_instantiation_record_v2(
        tampered, out
    )
    tampered = copy.deepcopy(record)
    tampered["parameters"]["values"]["freeze_v3_sha256"] = "0" * 64
    rehash_record(tampered)
    assert "instantiation_record_must_not_bind_freeze" in validate_instantiation_record_v2(
        tampered, out
    )
    tampered = copy.deepcopy(record)
    tampered["policy"]["approval_record_sha256"] = "0" * 64
    rehash_record(tampered)
    errors = validate_instantiation_record_v2(tampered, out)
    assert "approval_record_sha256_mismatch" in errors
    tampered = copy.deepcopy(record)
    tampered["validation_state"]["status"] = "blocked"
    rehash_record(tampered)
    assert "instantiation_not_passed" in validate_instantiation_record_v2(tampered, out)
    tampered = copy.deepcopy(record)
    tampered["validation_state"]["reason_codes"] = ["x"]
    rehash_record(tampered)
    assert "instantiation_has_reason_codes" in validate_instantiation_record_v2(
        tampered, out
    )
    tampered = copy.deepcopy(record)
    tampered["oracle_profile"]["profile_sha256"] = "0" * 64
    rehash_record(tampered)
    assert "oracle_profile_binding_invalid" in validate_instantiation_record_v2(
        tampered, out
    )
    tampered = copy.deepcopy(record)
    tampered["template_selection"]["policy_id"] = "rpp_ffffffffffffffff"
    rehash_record(tampered)
    assert "template_selection_policy_binding_mismatch" in validate_instantiation_record_v2(
        tampered, out
    )
    errors = validate_instantiation_record_v2(record, None)
    assert "runtime_snapshot_missing" in errors
    assert "compiler_manifest_missing" in errors
    assert "instantiation_artifacts_missing" in errors
    artifacts = dict(out)
    artifacts.pop("contract_bytes")
    assert "contract_bytes_missing" in validate_instantiation_record_v2(record, artifacts)
    artifacts = dict(out)
    artifacts["job_id"] = "tsk_other"
    assert "record_job_id_mismatch" in validate_instantiation_record_v2(record, artifacts)
    artifacts = dict(out)
    artifacts["input_request_fingerprint"] = "0" * 64
    assert "record_input_request_fingerprint_mismatch" in validate_instantiation_record_v2(
        record, artifacts
    )
    artifacts = dict(out)
    artifacts["case_set_v3_sha256"] = "0" * 64
    assert "case_set_v3_sha256_mismatch" in validate_instantiation_record_v2(
        record, artifacts
    )
    artifacts = dict(out)
    artifacts["policy_pack"] = {**out["policy_pack"], "policy_id": "rpp_ffffffffffffffff"}
    artifacts["approval_record"] = {
        **out["approval_record"],
        "approval_id": "par_0000000000000000",
    }
    errors = validate_instantiation_record_v2(record, artifacts)
    assert "policy_sha256_mismatch" in errors
    assert "approval_record_sha256_mismatch" in errors
    artifacts = dict(out)
    artifacts["input_hashes"] = {
        **out["input_hashes"],
        "parameter_schema_sha256": "0" * 64,
    }
    assert "input_hashes_parameter_schema_sha256_mismatch" in validate_instantiation_record_v2(
        record, artifacts
    )
    tampered = copy.deepcopy(record)
    tampered["job_id"] = "ghp_abcdefghijklmnop"
    rehash_record(tampered)
    artifacts = dict(out)
    artifacts["job_id"] = "ghp_abcdefghijklmnop"
    errors = validate_instantiation_record_v2(tampered, artifacts)
    assert any(e.startswith("instantiation_record_forbidden_content:") for e in errors)


def test_record_v2_revalidates_snapshot_and_manifest(v2_outputs):
    out = v2_outputs
    record = out["instantiation_record"]
    drift_snapshot = mutated_snapshot(
        out["runtime_snapshot"], mutations={"hashed_fields.python.version": "3.99.0"}
    )
    artifacts = dict(out)
    artifacts["runtime_snapshot"] = drift_snapshot
    errors = validate_instantiation_record_v2(record, artifacts)
    assert "environment_mismatch" in errors
    assert "runtime_snapshot_environment_mismatch:python.version" in errors
    assert "instantiation_record_snapshot_ref_mismatch" in errors
    tampered_manifest = copy.deepcopy(out["compiler_manifest"])
    tampered_manifest["manifest_sha256"] = "0" * 64
    artifacts = dict(out)
    artifacts["compiler_manifest"] = tampered_manifest
    errors = validate_instantiation_record_v2(record, artifacts)
    assert "compiler_manifest_hash_mismatch" in errors


def test_freeze_v3_validation_trust_and_tampering(v2_outputs, v3_freeze):
    out = v2_outputs
    artifacts = freeze_artifacts(out)
    freeze = v3_freeze
    assert validate_contract_freeze_v3(freeze, artifacts, TestTrustContext(), NOW) == []
    assert freeze["runtime_snapshot"] == runtime_snapshot_reference(out["runtime_snapshot"])
    assert freeze["compiler_manifest"] == compiler_manifest_reference(
        out["compiler_manifest"]
    )
    assert freeze["compiler"] == {
        key: out["runtime_snapshot"]["hashed_fields"]["compiler"][key]
        for key in COMPILER_KEYS
    }
    assert (
        freeze["policy_authorization"]["instantiation_record_sha256"]
        == out["instantiation_record_sha256"]
    )
    assert (
        freeze["policy_authorization"]["instantiation_record_schema_version"]
        == RECORD_V2_SCHEMA
    )
    errors = validate_contract_freeze_v3(freeze, artifacts, None, NOW)
    assert any("trust_root_unavailable" in error for error in errors)
    errors = validate_contract_freeze_v3(
        freeze, artifacts, TestTrustContext(verified=False), NOW
    )
    assert any("approval_unverified" in error for error in errors)
    errors = validate_contract_freeze_v3(
        freeze, artifacts, TestTrustContext(revoked=True), NOW
    )
    assert any("policy_revoked" in error for error in errors)
    errors = validate_contract_freeze_v3(
        freeze, artifacts, TestTrustContext(revocation_seq=2), NOW
    )
    assert any("approval_revocation_stale" in error for error in errors)
    errors = validate_contract_freeze_v3(
        freeze, artifacts, TestTrustContext(), "2027-01-02T00:00:00Z"
    )
    assert any("approval_expired" in error for error in errors)
    assert any("policy_expired" in error for error in errors)
    tampered = copy.deepcopy(freeze)
    tampered["invalidated"] = {
        "reason": "test",
        "invalidated_at": "2026-12-21T00:00:00Z",
    }
    assert "freeze_invalidated" in validate_contract_freeze_v3(
        tampered, artifacts, TestTrustContext(), NOW
    )
    tampered = copy.deepcopy(freeze)
    tampered["policy_version_tag"] = "ContractFreezeLifecycleV2"
    assert "freeze_version_tag_invalid" in validate_contract_freeze_v3(
        tampered, artifacts, TestTrustContext(), NOW
    )
    tampered = copy.deepcopy(freeze)
    tampered["oracle_profile"]["profile_sha256"] = "0" * 64
    errors = validate_contract_freeze_v3(tampered, artifacts, TestTrustContext(), NOW)
    assert "oracle_profile_binding_invalid" in errors
    assert "oracle_profile_sha256_mismatch" in errors
    tampered = copy.deepcopy(freeze)
    tampered["runtime_snapshot"]["snapshot_sha256"] = "0" * 64
    assert "freeze_snapshot_ref_mismatch" in validate_contract_freeze_v3(
        tampered, artifacts, TestTrustContext(), NOW
    )
    tampered = copy.deepcopy(freeze)
    tampered["compiler_manifest"]["manifest_sha256"] = "0" * 64
    assert "freeze_manifest_ref_mismatch" in validate_contract_freeze_v3(
        tampered, artifacts, TestTrustContext(), NOW
    )
    tampered = copy.deepcopy(freeze)
    tampered["compiler"]["version"] = "contract-compiler-v1"
    errors = validate_contract_freeze_v3(tampered, artifacts, TestTrustContext(), NOW)
    assert "freeze_compiler_version_unknown" in errors
    assert "freeze_compiler_mismatch:version" in errors
    assert "freeze_snapshot_compiler_mismatch:version" in errors
    assert "freeze_manifest_compiler_mismatch:version" in errors
    tampered = copy.deepcopy(freeze)
    tampered["policy_authorization"]["instantiation_record_sha256"] = "0" * 64
    assert "instantiation_record_sha256_mismatch" in validate_contract_freeze_v3(
        tampered, artifacts, TestTrustContext(), NOW
    )
    tampered = copy.deepcopy(freeze)
    tampered["policy_authorization"]["policy_sha256"] = "0" * 64
    errors = validate_contract_freeze_v3(tampered, artifacts, TestTrustContext(), NOW)
    assert "policy_authorization_policy_sha256_mismatch" in errors
    assert "record_policy_binding_mismatch" in errors
    tampered = copy.deepcopy(freeze)
    tampered["requirements_binding"]["user_intent_sha256"] = "0" * 64
    assert "requirements_binding_mismatch" in validate_contract_freeze_v3(
        tampered, artifacts, TestTrustContext(), NOW
    )
    tampered = copy.deepcopy(freeze)
    tampered["contract_sha256"] = "0" * 64
    errors = validate_contract_freeze_v3(tampered, artifacts, TestTrustContext(), NOW)
    assert "contract_sha256_mismatch" in errors
    assert "record_contract_sha256_mismatch" in errors
    tampered = copy.deepcopy(freeze)
    tampered["contract_id"] = "rc_0000000000000000"
    assert "contract_id_mismatch" in validate_contract_freeze_v3(
        tampered, artifacts, TestTrustContext(), NOW
    )
    tampered = copy.deepcopy(freeze)
    tampered["freeze"]["compiler_version"] = "contract-compiler-v1"
    assert "freeze_compiler_version_mismatch" in validate_contract_freeze_v3(
        tampered, artifacts, TestTrustContext(), NOW
    )
    tampered = copy.deepcopy(freeze)
    tampered["freeze"]["frozen_by"] = "human:reviewer"
    errors = validate_contract_freeze_v3(tampered, artifacts, TestTrustContext(), NOW)
    assert errors and any(error.startswith("schema:") for error in errors)
    tampered = copy.deepcopy(freeze)
    tampered["policy_authorization"]["instantiation_record_schema_version"] = (
        "ContractInstantiationRecordV1"
    )
    assert validate_contract_freeze_v3(tampered, artifacts, TestTrustContext(), NOW)
    artifacts_missing = dict(artifacts)
    artifacts_missing.pop("runtime_snapshot")
    artifacts_missing.pop("compiler_manifest")
    errors = validate_contract_freeze_v3(
        freeze, artifacts_missing, TestTrustContext(), NOW
    )
    assert "runtime_snapshot_missing" in errors
    assert "compiler_manifest_missing" in errors
    artifacts_legacy_record = dict(artifacts)
    legacy, _legacy_freeze = _old_legacy_outputs()
    artifacts_legacy_record["instantiation_record"] = legacy["instantiation_record"]
    errors = validate_contract_freeze_v3(
        freeze, artifacts_legacy_record, TestTrustContext(), NOW
    )
    assert "freeze_requires_instantiation_record_v2" in errors
    assert "instantiation:instantiation_record_v2_required" in errors
    tampered_record = copy.deepcopy(out["instantiation_record"])
    tampered_record["policy"]["policy_id"] = "rpp_ffffffffffffffff"
    rehash_record(tampered_record)
    tampered_freeze = copy.deepcopy(freeze)
    tampered_freeze["policy_authorization"]["instantiation_record_sha256"] = (
        instantiation_record_v2_sha256(tampered_record)
    )
    artifacts_record = dict(artifacts)
    artifacts_record["instantiation_record"] = tampered_record
    errors = validate_contract_freeze_v3(
        tampered_freeze, artifacts_record, TestTrustContext(), NOW
    )
    assert "record_policy_binding_mismatch" in errors


def test_freeze_v3_human_branch_still_snapshot_bound(v2_outputs, v3_freeze):
    out = v2_outputs
    artifacts = freeze_artifacts(out)
    human = copy.deepcopy(v3_freeze)
    human.pop("policy_authorization")
    human["authorization_mode"] = "human_frozen"
    human["freeze"] = {
        "frozen_by": "human:reviewer",
        "frozen_at": "2026-12-21T00:00:00Z",
        "approval_kind": "human_frozen",
        "review_record_sha256": "9" * 64,
    }
    assert schema_errors(FREEZE_V3_SCHEMA, human) == []
    assert validate_contract_freeze_v3(human, artifacts, None, None) == []
    invalid = copy.deepcopy(human)
    invalid["policy_authorization"] = v3_freeze["policy_authorization"]
    assert schema_errors(FREEZE_V3_SCHEMA, invalid)


# ---------------------------------------------------------------------------
# Freeze builder negatives, test-only injection, replay, path/secret
# ---------------------------------------------------------------------------


def test_build_freeze_v3_precheck_legacy_and_incomplete_outputs(v2_outputs):
    out = copy.deepcopy(v2_outputs)
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(out, None, frozen_at="2026-12-21T00:00:00Z")
    assert "oracle_validation_missing" in exc.value.reason_codes
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            out, _precheck(out, valid=False), frozen_at="2026-12-21T00:00:00Z"
        )
    assert "oracle_invalid" in exc.value.reason_codes
    legacy, _legacy_freeze = _old_legacy_outputs()
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            legacy,
            _precheck(legacy),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(),
            now=NOW,
        )
    assert "authoritative_instantiation_record_v2_required" in exc.value.reason_codes
    missing_snapshot = copy.deepcopy(v2_outputs)
    missing_snapshot.pop("runtime_snapshot")
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            missing_snapshot,
            _precheck(v2_outputs),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(),
            now=NOW,
        )
    assert "runtime_snapshot_missing" in exc.value.reason_codes
    missing_manifest = copy.deepcopy(v2_outputs)
    missing_manifest.pop("compiler_manifest")
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            missing_manifest,
            _precheck(v2_outputs),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(),
            now=NOW,
        )
    assert "compiler_manifest_missing" in exc.value.reason_codes
    incomplete = copy.deepcopy(v2_outputs)
    incomplete.pop("contract_bytes")
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            incomplete,
            _precheck(v2_outputs),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(),
            now=NOW,
        )
    assert "authoritative_outputs_incomplete" in exc.value.reason_codes
    assert "missing_output_field:contract_bytes" in exc.value.reason_codes


def test_build_freeze_v3_rejects_tampered_chain_and_bad_trust(v2_outputs):
    out = copy.deepcopy(v2_outputs)
    out["compiler_manifest"]["manifest_sha256"] = "0" * 64
    with pytest.raises(CompilerBlocked) as exc:
        _freeze_v3(out)
    assert "compiler_manifest_invalid" in exc.value.reason_codes
    assert "compiler_manifest_hash_mismatch" in exc.value.reason_codes
    out = copy.deepcopy(v2_outputs)
    out["instantiation_record"]["instantiation_record_id"] = "cir2_0000000000000000"
    with pytest.raises(CompilerBlocked) as exc:
        _freeze_v3(out)
    assert "instantiation_record_invalid" in exc.value.reason_codes
    assert "instantiation_record_id_mismatch" in exc.value.reason_codes
    out = copy.deepcopy(v2_outputs)
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            out,
            _precheck(out),
            frozen_at="not-a-time",
            trust_context=TestTrustContext(),
            now=NOW,
        )
    assert "frozen_at_invalid" in exc.value.reason_codes
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            copy.deepcopy(v2_outputs),
            _precheck(v2_outputs),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=None,
            now=NOW,
        )
    assert any("trust_root_unavailable" in code for code in exc.value.reason_codes)
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            copy.deepcopy(v2_outputs),
            _precheck(v2_outputs),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(revoked=True),
            now=NOW,
        )
    assert any("policy_revoked" in code for code in exc.value.reason_codes)


def test_test_only_injection_cannot_produce_accepted_artifacts(v2_outputs):
    out = v2_outputs
    snapshot = make_test_only_snapshot()
    errors = validate_compiler_runtime_snapshot(snapshot)
    assert "runtime_snapshot_capture_source_not_production" in errors
    assert validate_replay_environment(snapshot) == errors
    with pytest.raises(cr.RuntimeSnapshotError) as exc:
        cr.build_compiler_manifest(
            snapshot,
            input_bindings=out["compiler_manifest"]["input_bindings"],
            output_bindings=out["compiler_manifest"]["output_bindings"],
            generated_at="2026-12-21T00:00:00Z",
        )
    assert "runtime_snapshot_capture_source_not_production" in exc.value.reason_codes
    forged = forge_chain_for_snapshot(out, snapshot)
    manifest_errors = validate_compiler_manifest(
        forged["compiler_manifest"], snapshot, forged
    )
    assert "runtime_snapshot_capture_source_not_production" in manifest_errors
    record_errors = validate_instantiation_record_v2(
        forged["instantiation_record"], forged
    )
    assert "runtime_snapshot_capture_source_not_production" in record_errors
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            forged,
            _precheck(out),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(),
            now=NOW,
        )
    assert "runtime_snapshot_invalid" in exc.value.reason_codes
    assert "runtime_snapshot_capture_source_not_production" in exc.value.reason_codes
    drifted_test_snapshot = make_test_only_snapshot(
        mutations={"hashed_fields.python.version": "3.99.0"}
    )
    errors = validate_compiler_runtime_snapshot(drifted_test_snapshot)
    assert "runtime_snapshot_capture_source_not_production" in errors
    assert "environment_mismatch" in errors
    forged_drift = forge_chain_for_snapshot(out, drifted_test_snapshot)
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            forged_drift,
            _precheck(out),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(),
            now=NOW,
        )
    assert "runtime_snapshot_invalid" in exc.value.reason_codes
    assert "runtime_snapshot_capture_source_not_production" in exc.value.reason_codes
    # A hash-consistent production-marked manifest bound to a test-only snapshot is also
    # rejected by the public validator (defense in depth).
    forged_manifest = forge_manifest_for_snapshot(out["compiler_manifest"], snapshot)
    assert forged_manifest["manifest_sha256"] == compiler_manifest_sha256(forged_manifest)
    assert "runtime_snapshot_capture_source_not_production" in (
        validate_compiler_manifest(forged_manifest, snapshot, out)
    )


def test_path_traversal_and_secret_like_values_rejected(v2_outputs):
    base = v2_outputs["runtime_snapshot"]
    snapshot = copy.deepcopy(base)
    snapshot["hashed_fields"]["dependencies"]["lockfile"]["path"] = "../etc/passwd"
    errors = validate_compiler_runtime_snapshot(snapshot)
    assert errors and any(error.startswith("schema:") for error in errors)
    snapshot = copy.deepcopy(base)
    snapshot["hashed_fields"]["schema_bundle"]["schemas"][0]["file"] = (
        "schemas/../../secret.schema.json"
    )
    errors = validate_compiler_runtime_snapshot(snapshot)
    assert errors and any(error.startswith("schema:") for error in errors)
    snapshot = copy.deepcopy(base)
    snapshot["hashed_fields"]["compiler"]["implementation_files"][0]["path"] = (
        "/Users/me/secret.py"
    )
    errors = validate_compiler_runtime_snapshot(snapshot)
    assert errors and any(error.startswith("schema:") for error in errors)
    snapshot = copy.deepcopy(base)
    snapshot["non_hashed_metadata"]["host_platform_release"] = "/Users/me/x"
    rehash_snapshot(snapshot)
    errors = validate_compiler_runtime_snapshot(snapshot)
    assert errors and any(error.startswith("schema:") for error in errors)
    snapshot = copy.deepcopy(base)
    snapshot["non_hashed_metadata"]["host_platform_release"] = "ghp_abcdefghijklmnop"
    rehash_snapshot(snapshot)
    errors = validate_compiler_runtime_snapshot(snapshot)
    assert "runtime_snapshot_forbidden_content:non_hashed_metadata.host_platform_release" in (
        errors
    )
    snapshot = copy.deepcopy(base)
    snapshot["hashed_fields"]["target"]["os"] = "darwin"
    snapshot["hashed_fields"]["target"]["arch"] = "x86_64"
    snapshot["hashed_fields"]["target"]["abi"] = "sysv-amd64"
    snapshot["hashed_fields"]["target"]["selection"] = "explicit_target"
    rehash_snapshot(snapshot)
    assert "runtime_snapshot_target_invalid" in validate_compiler_runtime_snapshot(
        snapshot
    )
    tampered = copy.deepcopy(v2_outputs["compiler_manifest"])
    tampered["input_bindings"]["job_id"] = "ghp_abcdefghijklmnop"
    rehash_manifest(tampered)
    errors = validate_compiler_manifest(tampered, base, v2_outputs)
    assert any(e.startswith("compiler_manifest_forbidden_content:") for e in errors)
    tampered = copy.deepcopy(v2_outputs["instantiation_record"])
    tampered["job_id"] = "ghp_abcdefghijklmnop"
    rehash_record(tampered)
    errors = validate_instantiation_record_v2(tampered, v2_outputs)
    assert any(e.startswith("instantiation_record_forbidden_content:") for e in errors)


def test_replay_environment_mismatch_rejected_never_pass(v2_outputs, v3_freeze):
    out = v2_outputs
    snapshot = out["runtime_snapshot"]
    assert validate_replay_environment(snapshot) == []
    drift_snapshot = mutated_snapshot(
        snapshot, mutations={"hashed_fields.dependencies.lockfile.sha256": "0" * 64}
    )
    replay_errors = validate_replay_environment(drift_snapshot)
    assert "environment_mismatch" in replay_errors
    assert (
        "runtime_snapshot_environment_mismatch:dependencies.lockfile.sha256"
        in replay_errors
    )
    frozen_artifacts = freeze_artifacts(out)
    artifacts_drift = dict(frozen_artifacts)
    artifacts_drift["runtime_snapshot"] = drift_snapshot
    errors = validate_contract_freeze_v3(
        v3_freeze, artifacts_drift, TestTrustContext(), NOW
    )
    assert "environment_mismatch" in errors
    assert "freeze_snapshot_ref_mismatch" in errors
    forged_drift = forge_chain_for_snapshot(out, drift_snapshot)
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            forged_drift,
            _precheck(out),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(),
            now=NOW,
        )
    assert "runtime_snapshot_invalid" in exc.value.reason_codes
    assert "environment_mismatch" in exc.value.reason_codes


def test_explicit_target_contradicting_facts_fails_closed(v2_outputs):
    out = v2_outputs
    target_snapshot = mutated_snapshot(
        out["runtime_snapshot"],
        mutations={
            "hashed_fields.target": {
                "selection": "explicit_target",
                "os": "linux",
                "arch": "aarch64",
                "abi": "aarch64-linux",
                "output_dependency": "none_pure_python_schema_compiler",
            }
        },
    )
    # The snapshot itself is environment-consistent (known explicit target tuple); the
    # contradiction is with the deterministic facts bound in the compilation artifacts.
    assert validate_compiler_runtime_snapshot(target_snapshot) == []
    forged = forge_chain_for_snapshot(out, target_snapshot)
    manifest_errors = validate_compiler_manifest(
        forged["compiler_manifest"], target_snapshot, forged
    )
    assert "compiler_manifest_target_facts_mismatch" in manifest_errors
    record_errors = validate_instantiation_record_v2(
        forged["instantiation_record"], forged
    )
    assert "compiler_manifest_target_facts_mismatch" in record_errors
    with pytest.raises(CompilerBlocked) as exc:
        build_contract_freeze_v3(
            forged,
            _precheck(out),
            frozen_at="2026-12-21T00:00:00Z",
            trust_context=TestTrustContext(),
            now=NOW,
        )
    assert "compiler_manifest_invalid" in exc.value.reason_codes
    assert "compiler_manifest_target_facts_mismatch" in exc.value.reason_codes


# ---------------------------------------------------------------------------
# Hash chain propagation and fail-closed capture
# ---------------------------------------------------------------------------


CHAIN_MUTATIONS = [
    pytest.param(
        lambda s: set_path(s, "hashed_fields.python.version", "3.99.0"),
        id="python-version",
    ),
    pytest.param(
        lambda s: set_path(s, "hashed_fields.python.abi_tag", "cpython-999-x"),
        id="python-abi",
    ),
    pytest.param(
        lambda s: set_path(s, "hashed_fields.host.os", _other_host_os(s)),
        id="host-os",
    ),
    pytest.param(
        lambda s: s["hashed_fields"].__setitem__(
            "target",
            {
                "selection": "explicit_target",
                "os": "linux",
                "arch": "x86_64",
                "abi": "sysv-amd64",
                "output_dependency": "none_pure_python_schema_compiler",
            },
        ),
        id="target",
    ),
    pytest.param(_toolchain_applicable_true, id="toolchain"),
    pytest.param(
        lambda s: _set_dependency(s, "jsonschema", "version", "9.9.9"),
        id="dependency-version",
    ),
    pytest.param(
        lambda s: _set_dependency(s, "jsonschema", "source", "conda"),
        id="dependency-source",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.dependencies.lockfile.sha256", "0" * 64
        ),
        id="lockfile-digest",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.canonical_serializer.implementation_sha256", "0" * 64
        ),
        id="serializer-implementation",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.schema_bundle.bundle_sha256", "0" * 64
        ),
        id="schema-bundle-hash",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.compiler.version", "contract-compiler-v9"
        ),
        id="compiler-version",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.compiler.rule_set_version", "policy-rules-v9"
        ),
        id="rule-set-version",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.compiler.manifest_version", "compiler-manifest-v9"
        ),
        id="manifest-version",
    ),
    pytest.param(
        lambda s: set_path(
            s, "hashed_fields.compiler.implementation_sha256", "0" * 64
        ),
        id="compiler-implementation",
    ),
]


def _rebind_freeze_for_snapshot(freeze, forged, snapshot):
    rebound = copy.deepcopy(freeze)
    rebound["runtime_snapshot"] = runtime_snapshot_reference(snapshot)
    rebound["compiler_manifest"] = compiler_manifest_reference(
        forged["compiler_manifest"]
    )
    for key in COMPILER_KEYS:
        rebound["compiler"][key] = snapshot["hashed_fields"]["compiler"][key]
    rebound["freeze"]["compiler_version"] = snapshot["hashed_fields"]["compiler"]["version"]
    rebound["policy_authorization"]["instantiation_record_sha256"] = forged[
        "instantiation_record_sha256"
    ]
    return rebound


@pytest.mark.parametrize("mutate", CHAIN_MUTATIONS)
def test_bound_field_change_changes_snapshot_and_chain_hashes(
    v2_outputs, v3_freeze, mutate
):
    out = v2_outputs
    base_snapshot = out["runtime_snapshot"]
    snapshot = copy.deepcopy(base_snapshot)
    mutate(snapshot)
    rehash_snapshot(snapshot)
    assert snapshot["snapshot_sha256"] != base_snapshot["snapshot_sha256"]
    assert snapshot["snapshot_id"] != base_snapshot["snapshot_id"]
    forged = forge_chain_for_snapshot(out, snapshot)
    assert (
        forged["compiler_manifest"]["manifest_sha256"]
        != out["compiler_manifest"]["manifest_sha256"]
    )
    assert (
        forged["instantiation_record_sha256"]
        != out["instantiation_record_sha256"]
    )
    rebound = _rebind_freeze_for_snapshot(v3_freeze, forged, snapshot)
    assert contract_freeze_v3_sha256(rebound) != contract_freeze_v3_sha256(v3_freeze)


def test_capture_failures_fail_closed(monkeypatch, v2_outputs):
    class FakeMetadata:
        class PackageNotFoundError(Exception):
            pass

        @staticmethod
        def distribution(name):
            raise FakeMetadata.PackageNotFoundError(name)

    monkeypatch.setattr(cr, "importlib_metadata", FakeMetadata)
    with pytest.raises(cr.RuntimeSnapshotError) as exc:
        capture_runtime_snapshot()
    assert any(
        code.startswith("runtime_snapshot_dependency_missing:")
        for code in exc.value.reason_codes
    )
    errors = validate_compiler_runtime_snapshot(v2_outputs["runtime_snapshot"])
    assert "runtime_snapshot_current_environment_unavailable" in errors
    with pytest.raises(CompilerBlocked) as exc:
        _instantiate_v2()
    assert any(
        code.startswith("runtime_snapshot_dependency_missing:")
        for code in exc.value.reason_codes
    )


def test_capture_missing_schema_file_and_unknown_host_fail_closed(monkeypatch):
    monkeypatch.setattr(
        cr,
        "SCHEMA_BUNDLE_ENTRIES",
        cr.SCHEMA_BUNDLE_ENTRIES
        + (("MissingV1", 1, "schemas/MissingV1.schema.json"),),
    )
    with pytest.raises(cr.RuntimeSnapshotError) as exc:
        capture_runtime_snapshot()
    assert any(
        code.startswith("runtime_snapshot_file_missing:")
        for code in exc.value.reason_codes
    )


def test_capture_unknown_host_and_dependency_source_fail_closed(monkeypatch):
    fake_platform = SimpleNamespace(
        system=lambda: "Plan9", machine=lambda: "sparc", release=lambda: "1"
    )
    monkeypatch.setattr(cr, "platform", fake_platform)
    with pytest.raises(cr.RuntimeSnapshotError) as exc:
        capture_runtime_snapshot()
    assert "runtime_snapshot_host_os_unsupported" in exc.value.reason_codes


def test_capture_dependency_source_missing_fails_closed(monkeypatch):
    class FakeDistribution:
        version = "1.0.0"
        files = []
        metadata = {}

    class FakeMetadata:
        class PackageNotFoundError(Exception):
            pass

        @staticmethod
        def distribution(name):
            return FakeDistribution()

    monkeypatch.setattr(cr, "importlib_metadata", FakeMetadata)
    with pytest.raises(cr.RuntimeSnapshotError) as exc:
        capture_runtime_snapshot()
    assert any(
        code.startswith("runtime_snapshot_dependency_source_unknown:")
        for code in exc.value.reason_codes
    )


def test_capture_secret_like_platform_release_fails_closed(monkeypatch):
    fake_platform = SimpleNamespace(
        system=lambda: "Darwin",
        machine=lambda: "arm64",
        release=lambda: "ghp_abcdefghijklmnop",
        python_version=lambda: "3.11.8",
    )
    monkeypatch.setattr(cr, "platform", fake_platform)
    with pytest.raises(cr.RuntimeSnapshotError) as exc:
        capture_runtime_snapshot()
    assert "runtime_snapshot_capture_invalid" in exc.value.reason_codes
    assert any(
        code.startswith("runtime_snapshot_forbidden_content:")
        for code in exc.value.reason_codes
    )


def test_manifest_builder_rejects_secret_like_bindings(v2_outputs):
    out = v2_outputs
    input_bindings = copy.deepcopy(out["compiler_manifest"]["input_bindings"])
    input_bindings["job_id"] = "ghp_abcdefghijklmnop"
    output_bindings = copy.deepcopy(out["compiler_manifest"]["output_bindings"])
    with pytest.raises(cr.RuntimeSnapshotError) as exc:
        cr.build_compiler_manifest(
            out["runtime_snapshot"],
            input_bindings=input_bindings,
            output_bindings=output_bindings,
            generated_at="2026-12-21T00:00:00Z",
        )
    assert "compiler_manifest_invalid" in exc.value.reason_codes
    assert any(
        code.startswith("compiler_manifest_forbidden_content:")
        for code in exc.value.reason_codes
    )


def test_contract_compiler_replay_wrapper(v2_outputs):
    from schemas import contract_compiler

    snapshot = v2_outputs["runtime_snapshot"]
    assert contract_compiler.validate_replay_environment(snapshot) == []
    drift = mutated_snapshot(
        snapshot, mutations={"hashed_fields.python.version": "3.99.0"}
    )
    errors = contract_compiler.validate_replay_environment(drift)
    assert "environment_mismatch" in errors


def test_duplicate_schema_bundle_and_implementation_entries_rejected(v2_outputs):
    base = v2_outputs["runtime_snapshot"]
    snapshot = copy.deepcopy(base)
    entries = snapshot["hashed_fields"]["schema_bundle"]["schemas"]
    entries[-1] = copy.deepcopy(entries[0])
    entries[-1]["sha256"] = "0" * 64
    rehash_snapshot(snapshot)
    assert validate_compiler_runtime_snapshot(snapshot)
    snapshot = copy.deepcopy(base)
    files = snapshot["hashed_fields"]["compiler"]["implementation_files"]
    files[-1] = copy.deepcopy(files[0])
    files[-1]["sha256"] = "0" * 64
    rehash_snapshot(snapshot)
    assert validate_compiler_runtime_snapshot(snapshot)
