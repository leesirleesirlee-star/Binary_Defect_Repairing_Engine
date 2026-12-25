"""Versioned compiler runtime snapshot and manifest semantics (ADR-0020, #448).

Authoritative provenance path:
CompilerRuntimeSnapshotV1 -> CompilerManifestV1 -> ContractInstantiationRecordV2 ->
RepairContractFreezeV3.

This module is provenance/reproducibility only: it is not a Guest proof, not an independent
verifier trust root, not a signing attestation, and not P0-7/P0-10 completion. Historical
ContractInstantiationRecordV1 / RepairContractFreezeV2 validators and canonical vectors remain
unchanged and are NOT accepted by this authoritative path.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import platform
import re
import sys
import sysconfig
from datetime import UTC, datetime
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any

from schemas import oracle_semantics
from schemas.policy_lifecycle_semantics import (
    ORACLE_EXIT_PROFILE_SHA256,
    policy_approval_record_sha256,
    policy_pack_sha256,
    schema_errors,
    validate_policy_authorization,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

# ---------------------------------------------------------------------------
# Versioned schema / format identifiers
# ---------------------------------------------------------------------------

SNAPSHOT_SCHEMA = "CompilerRuntimeSnapshotV1"
SNAPSHOT_VERSION = 1
MANIFEST_SCHEMA = "CompilerManifestV1"
RECORD_V1_SCHEMA = "ContractInstantiationRecordV1"
RECORD_V2_SCHEMA = "ContractInstantiationRecordV2"
FREEZE_V2_SCHEMA = "RepairContractFreezeV2"
FREEZE_V3_SCHEMA = "RepairContractFreezeV3"
FREEZE_V3_VERSION_TAG = "ContractFreezeLifecycleV3"

COMPILER_ID = "bdre.contract_compiler"
COMPILER_VERSION_V2 = "contract-compiler-v2"
RULE_SET_VERSION_V2 = "policy-rules-v1"
MANIFEST_VERSION = "compiler-manifest-v1"

KNOWN_COMPILER_VERSIONS = (COMPILER_VERSION_V2,)
KNOWN_RULE_SET_VERSIONS = (RULE_SET_VERSION_V2,)
KNOWN_MANIFEST_VERSIONS = (MANIFEST_VERSION,)

PRODUCTION_CAPTURE_SOURCE = "production_environment"
TEST_ONLY_CAPTURE_SOURCE = "test_only_injection"
CAPTURE_SOURCES = (PRODUCTION_CAPTURE_SOURCE, TEST_ONLY_CAPTURE_SOURCE)

CANONICAL_JSON_ID = "bdre-canonical-json"
CANONICAL_JSON_VERSION = "1"
CANONICAL_DOMAIN_SEPARATION = "domain-newline-v1"

PYTHON_IMPLEMENTATIONS = ("cpython",)
TOOLCHAIN_NOT_APPLICABLE_REASON = "pure_python_schema_compiler_no_native_toolchain"
OUTPUT_DEPENDENCY_NONE = "none_pure_python_schema_compiler"

HOST_OS_VALUES = ("darwin", "linux")
ARCH_VALUES = ("aarch64", "x86_64")
TARGET_ABI_BY_PLATFORM = {
    ("darwin", "aarch64"): "darwin-arm64",
    ("darwin", "x86_64"): "darwin-x86_64",
    ("linux", "aarch64"): "aarch64-linux",
    ("linux", "x86_64"): "sysv-amd64",
}
TARGET_ABIS = tuple(sorted(set(TARGET_ABI_BY_PLATFORM.values())))

CRITICAL_DEPENDENCIES = (
    "attrs",
    "jsonschema",
    "jsonschema-specifications",
    "referencing",
    "rpds-py",
)
KNOWN_DEPENDENCY_SOURCES = ("conda", "pip", "poetry", "uv")
LOCKFILE_PATH = "requirements.txt"

COMPILER_IMPLEMENTATION_FILES = (
    "schemas/compiler_runtime.py",
    "schemas/contract_compiler.py",
    "schemas/instantiation_semantics.py",
    "schemas/oracle_semantics.py",
    "schemas/policy_lifecycle_semantics.py",
    "schemas/ws2b0_semantics.py",
)

SCHEMA_BUNDLE_VERSION = "contract-schema-bundle-v1"
KNOWN_SCHEMA_BUNDLE_VERSIONS = (SCHEMA_BUNDLE_VERSION,)
SCHEMA_BUNDLE_ENTRIES = (
    ("CaseSetV3", 3, "schemas/CaseSetV3.schema.json"),
    ("CompilerManifestV1", 1, "schemas/CompilerManifestV1.schema.json"),
    ("CompilerRuntimeSnapshotV1", 1, "schemas/CompilerRuntimeSnapshotV1.schema.json"),
    ("ContractInstantiationRecordV1", 1, "schemas/ContractInstantiationRecordV1.schema.json"),
    ("ContractInstantiationRecordV2", 2, "schemas/ContractInstantiationRecordV2.schema.json"),
    ("OracleObservationV1", 1, "schemas/OracleObservationV1.schema.json"),
    ("OracleProfileV1", 1, "schemas/OracleProfileV1.schema.json"),
    ("OracleValidationRecordV1", 1, "schemas/OracleValidationRecordV1.schema.json"),
    ("PolicyApprovalRecordV1", 1, "schemas/PolicyApprovalRecordV1.schema.json"),
    ("RepairContractFreezeV2", 2, "schemas/RepairContractFreezeV2.schema.json"),
    ("RepairContractFreezeV3", 3, "schemas/RepairContractFreezeV3.schema.json"),
    ("RepairContractV1", 1, "schemas/RepairContractV1.schema.json"),
    ("RepairIntentV1", 1, "schemas/RepairIntentV1.schema.json"),
    ("RepairPolicyPackV1", 1, "schemas/RepairPolicyPackV1.schema.json"),
)

_HOST_OS_ALIASES = {"darwin": "darwin", "linux": "linux"}
_HOST_ARCH_ALIASES = {
    "aarch64": "aarch64",
    "amd64": "x86_64",
    "arm64": "aarch64",
    "x86_64": "x86_64",
}

_DEP_VERSION_RE = re.compile(r"^[0-9][A-Za-z0-9.+!_-]{0,63}$")
_SAFE_REL_PATH_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
_FORBIDDEN_CONTENT_RE = re.compile(
    r"(?i)(ghp_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9]{8,}|bearer[\s:]|token\s*=|secret\s*=|"
    r"password\s*=|api[_-]?key|private[_-]?key|/Users/|/home/|/etc/|/tmp/|C:\\|~/)"
)


class RuntimeSnapshotError(Exception):
    """Fail-closed environment capture / manifest construction error."""

    def __init__(self, reason_codes: list[str]):
        super().__init__(",".join(sorted(set(reason_codes))))
        self.reason_codes = sorted(set(reason_codes))


# ---------------------------------------------------------------------------
# Canonical serializer (normative; identity/version/domain are bound in snapshot)
# ---------------------------------------------------------------------------


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def domain_sha256(domain: str, value: Any) -> str:
    return hashlib.sha256((domain + "\n" + canonical_json(value)).encode("utf-8")).hexdigest()


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def serializer_implementation_descriptor() -> dict[str, Any]:
    return {
        "id": CANONICAL_JSON_ID,
        "version": CANONICAL_JSON_VERSION,
        "domain_separation": CANONICAL_DOMAIN_SEPARATION,
        "functions": {
            "canonical_json": inspect.getsource(canonical_json).replace("\r\n", "\n"),
            "domain_sha256": inspect.getsource(domain_sha256).replace("\r\n", "\n"),
        },
    }


def canonical_serializer_implementation_sha256() -> str:
    return domain_sha256(
        "CanonicalSerializerImplementationV1", serializer_implementation_descriptor()
    )


def _canonical_serializer_block() -> dict[str, Any]:
    return {
        "id": CANONICAL_JSON_ID,
        "version": CANONICAL_JSON_VERSION,
        "domain_separation": CANONICAL_DOMAIN_SEPARATION,
        "implementation_sha256": canonical_serializer_implementation_sha256(),
    }


# ---------------------------------------------------------------------------
# Repository file helpers (repository-relative paths only; never emitted absolute)
# ---------------------------------------------------------------------------


def _safe_relative_path(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if value.startswith("/") or "\\" in value or "~" in value:
        return False
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        return False
    return bool(_SAFE_REL_PATH_RE.match(value))


def _read_repo_file(rel_path: str) -> bytes:
    if not _safe_relative_path(rel_path):
        raise RuntimeSnapshotError(["runtime_snapshot_unsafe_path"])
    root = REPO_ROOT.resolve()
    candidate = (root / rel_path).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise RuntimeSnapshotError(["runtime_snapshot_unsafe_path"]) from exc
    if not candidate.is_file():
        raise RuntimeSnapshotError(["runtime_snapshot_file_missing:" + rel_path])
    try:
        return candidate.read_bytes()
    except OSError as exc:
        raise RuntimeSnapshotError(["runtime_snapshot_file_unreadable:" + rel_path]) from exc


def _file_sha256(rel_path: str) -> str:
    return _sha_bytes(_read_repo_file(rel_path))


# ---------------------------------------------------------------------------
# Environment capture blocks
# ---------------------------------------------------------------------------


def _python_block() -> dict[str, Any]:
    implementation = sys.implementation.name.lower()
    if implementation not in PYTHON_IMPLEMENTATIONS:
        raise RuntimeSnapshotError(["runtime_snapshot_python_implementation_unsupported"])
    version = platform.python_version()
    abi_tag = sysconfig.get_config_var("SOABI") or ""
    cache_tag = sys.implementation.cache_tag or ""
    if not abi_tag:
        raise RuntimeSnapshotError(["runtime_snapshot_python_abi_missing"])
    if not cache_tag:
        raise RuntimeSnapshotError(["runtime_snapshot_python_cache_tag_missing"])
    return {
        "implementation": implementation,
        "version": version,
        "abi_tag": abi_tag,
        "cache_tag": cache_tag,
    }


def _host_block() -> dict[str, Any]:
    os_name = _HOST_OS_ALIASES.get(platform.system().lower())
    arch = _HOST_ARCH_ALIASES.get(platform.machine().lower())
    if os_name is None:
        raise RuntimeSnapshotError(["runtime_snapshot_host_os_unsupported"])
    if arch is None:
        raise RuntimeSnapshotError(["runtime_snapshot_host_arch_unsupported"])
    return {"os": os_name, "arch": arch, "output_dependency": OUTPUT_DEPENDENCY_NONE}


def _host_default_target(host: dict[str, Any]) -> dict[str, Any]:
    abi = TARGET_ABI_BY_PLATFORM[(host["os"], host["arch"])]
    return {
        "selection": "documented_host_default",
        "os": host["os"],
        "arch": host["arch"],
        "abi": abi,
        "output_dependency": OUTPUT_DEPENDENCY_NONE,
    }


def _target_block(host: dict[str, Any], target: dict[str, Any] | None) -> dict[str, Any]:
    if target is None:
        return _host_default_target(host)
    if not isinstance(target, dict) or set(target) != {"os", "arch", "abi"}:
        raise RuntimeSnapshotError(["runtime_snapshot_target_invalid"])
    os_name = target["os"]
    arch = target["arch"]
    abi = target["abi"]
    if not all(isinstance(item, str) for item in (os_name, arch, abi)):
        raise RuntimeSnapshotError(["runtime_snapshot_target_invalid"])
    expected = TARGET_ABI_BY_PLATFORM.get((os_name, arch))
    if expected is None or abi != expected:
        raise RuntimeSnapshotError(["runtime_snapshot_target_invalid"])
    return {
        "selection": "explicit_target",
        "os": os_name,
        "arch": arch,
        "abi": abi,
        "output_dependency": OUTPUT_DEPENDENCY_NONE,
    }


def _toolchain_block() -> dict[str, Any]:
    # Pure-Python schema compiler: no native compiler/linker/assembler is invoked.
    # The fields are explicit (not omitted) with applicable=false and a fixed reason.
    return {
        "applicable": False,
        "reason": TOOLCHAIN_NOT_APPLICABLE_REASON,
        "name": None,
        "version": None,
        "target": None,
        "flags": [],
    }


def _dependencies_block() -> dict[str, Any]:
    lock_sha = _file_sha256(LOCKFILE_PATH)
    packages: list[dict[str, Any]] = []
    for name in CRITICAL_DEPENDENCIES:
        try:
            dist = importlib_metadata.distribution(name)
        except importlib_metadata.PackageNotFoundError as exc:
            raise RuntimeSnapshotError(["runtime_snapshot_dependency_missing:" + name]) from exc
        version = dist.version
        if not isinstance(version, str) or not _DEP_VERSION_RE.match(version):
            raise RuntimeSnapshotError(
                ["runtime_snapshot_dependency_version_invalid:" + name]
            )
        installer: str | None = None
        for item in dist.files or ():
            if item.name == "INSTALLER":
                try:
                    text = Path(dist.locate_file(item)).read_text(encoding="utf-8")
                except OSError as exc:
                    raise RuntimeSnapshotError(
                        ["runtime_snapshot_dependency_source_unreadable:" + name]
                    ) from exc
                installer = text.strip().lower()
                break
        if installer not in KNOWN_DEPENDENCY_SOURCES:
            raise RuntimeSnapshotError(["runtime_snapshot_dependency_source_unknown:" + name])
        packages.append({"name": name, "version": version, "source": installer})
    packages.sort(key=lambda item: item["name"])
    return {"lockfile": {"path": LOCKFILE_PATH, "sha256": lock_sha}, "packages": packages}


def _schema_bundle_block() -> dict[str, Any]:
    entries = [
        {
            "name": name,
            "version": version,
            "file": rel_path,
            "sha256": _file_sha256(rel_path),
        }
        for name, version, rel_path in SCHEMA_BUNDLE_ENTRIES
    ]
    bundle_sha256 = domain_sha256(
        "ContractSchemaBundleV1",
        {"bundle_version": SCHEMA_BUNDLE_VERSION, "schemas": entries},
    )
    return {
        "bundle_version": SCHEMA_BUNDLE_VERSION,
        "bundle_sha256": bundle_sha256,
        "schemas": entries,
    }


def _compiler_block() -> dict[str, Any]:
    files = [
        {"path": rel_path, "sha256": _file_sha256(rel_path)}
        for rel_path in COMPILER_IMPLEMENTATION_FILES
    ]
    return {
        "compiler_id": COMPILER_ID,
        "version": COMPILER_VERSION_V2,
        "rule_set_version": RULE_SET_VERSION_V2,
        "manifest_version": MANIFEST_VERSION,
        "implementation_sha256": domain_sha256("CompilerImplementationV1", {"files": files}),
        "implementation_files": files,
    }


def _non_hashed_metadata() -> dict[str, Any]:
    release = platform.release() or ""
    if not re.match(r"^[A-Za-z0-9_.+-]{1,64}$", release):
        release = "unavailable"
    return {
        "classification": "non_semantic_display_only",
        "captured_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host_platform_release": release,
    }


def capture_runtime_snapshot(target: dict[str, Any] | None = None) -> dict[str, Any]:
    """Capture the real production environment as CompilerRuntimeSnapshotV1.

    Only the compilation `target` declaration is an input (explicit target or the documented
    host default). There is no environment override/injection parameter: python, host,
    dependencies, serializer, schema bundle and compiler identity always come from the running
    interpreter and repository files. Missing/unknown environment data raises
    RuntimeSnapshotError (fail closed).
    """
    host = _host_block()
    hashed_fields = {
        "capture_source": PRODUCTION_CAPTURE_SOURCE,
        "python": _python_block(),
        "host": host,
        "target": _target_block(host, target),
        "toolchain": _toolchain_block(),
        "dependencies": _dependencies_block(),
        "canonical_serializer": _canonical_serializer_block(),
        "schema_bundle": _schema_bundle_block(),
        "compiler": _compiler_block(),
    }
    snapshot: dict[str, Any] = {
        "schema_version": SNAPSHOT_SCHEMA,
        "snapshot_version": SNAPSHOT_VERSION,
        "snapshot_id": "crs_0000000000000000",
        "snapshot_sha256": "0" * 64,
        "hashed_fields": hashed_fields,
        "non_hashed_metadata": _non_hashed_metadata(),
    }
    errors = schema_errors(SNAPSHOT_SCHEMA, snapshot)
    if errors:
        raise RuntimeSnapshotError(
            ["runtime_snapshot_capture_invalid"] + ["schema:" + error for error in errors]
        )
    forbidden = _forbidden_errors(snapshot, "runtime_snapshot_forbidden_content:")
    if forbidden:
        raise RuntimeSnapshotError(["runtime_snapshot_capture_invalid"] + forbidden)
    snapshot["snapshot_sha256"] = compiler_runtime_snapshot_sha256(snapshot)
    snapshot["snapshot_id"] = derive_runtime_snapshot_id(snapshot)
    return snapshot


# ---------------------------------------------------------------------------
# Domain-separated hashes and IDs
# ---------------------------------------------------------------------------


def _snapshot_hash_basis(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": snapshot["schema_version"],
        "snapshot_version": snapshot["snapshot_version"],
        "hashed_fields": snapshot["hashed_fields"],
    }


def compiler_runtime_snapshot_sha256(snapshot: dict[str, Any]) -> str:
    return domain_sha256(SNAPSHOT_SCHEMA, _snapshot_hash_basis(snapshot))


def derive_runtime_snapshot_id(snapshot: dict[str, Any]) -> str:
    return "crs_" + compiler_runtime_snapshot_sha256(snapshot)[:16]


def runtime_snapshot_reference(snapshot: dict[str, Any]) -> dict[str, Any]:
    ref = _snapshot_reference_or_none(snapshot)
    if ref is None:
        raise RuntimeSnapshotError(["runtime_snapshot_missing"])
    return ref


def _manifest_hash_basis(manifest: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": manifest["schema_version"],
        "manifest_version": manifest["manifest_version"],
        "compiler": manifest["compiler"],
        "runtime_snapshot": manifest["runtime_snapshot"],
        "input_bindings": manifest["input_bindings"],
        "output_bindings": manifest["output_bindings"],
    }


def compiler_manifest_sha256(manifest: dict[str, Any]) -> str:
    return domain_sha256(MANIFEST_SCHEMA, _manifest_hash_basis(manifest))


def derive_compiler_manifest_id(manifest: dict[str, Any]) -> str:
    return "cm_" + compiler_manifest_sha256(manifest)[:16]


def compiler_manifest_reference(manifest: dict[str, Any]) -> dict[str, Any]:
    ref = _manifest_reference_or_none(manifest)
    if ref is None:
        raise RuntimeSnapshotError(["compiler_manifest_missing"])
    return ref


def _instantiation_record_v2_basis(record: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(record)
    out.pop("instantiation_record_id", None)
    out.pop("audit", None)
    return out


def instantiation_record_v2_sha256(record: dict[str, Any]) -> str:
    return domain_sha256(RECORD_V2_SCHEMA, _instantiation_record_v2_basis(record))


def derive_instantiation_record_v2_id(record: dict[str, Any]) -> str:
    return "cir2_" + instantiation_record_v2_sha256(record)[:16]


def _normalize_freeze_v3(freeze: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(freeze)
    if isinstance(out.get("freeze"), dict) and "frozen_at" in out["freeze"]:
        out["freeze"]["frozen_at"] = "1970-01-01T00:00:00Z"
    return out


def contract_freeze_v3_sha256(freeze: dict[str, Any]) -> str:
    return domain_sha256(FREEZE_V3_SCHEMA, _normalize_freeze_v3(freeze))


def _compiler_identity_fields() -> tuple[str, ...]:
    return ("compiler_id", "version", "rule_set_version", "manifest_version",
            "implementation_sha256")


def _snapshot_reference_or_none(snapshot: Any) -> dict[str, Any] | None:
    if not isinstance(snapshot, dict):
        return None
    keys = ("schema_version", "snapshot_version", "snapshot_id", "snapshot_sha256")
    if not all(key in snapshot for key in keys):
        return None
    return {key: snapshot[key] for key in keys}


def _manifest_reference_or_none(manifest: Any) -> dict[str, Any] | None:
    if not isinstance(manifest, dict):
        return None
    keys = ("schema_version", "manifest_version", "manifest_id", "manifest_sha256")
    if not all(key in manifest for key in keys):
        return None
    return {key: manifest[key] for key in keys}


# ---------------------------------------------------------------------------
# Manifest construction
# ---------------------------------------------------------------------------


def build_compiler_manifest(
    runtime_snapshot: dict[str, Any],
    *,
    input_bindings: dict[str, Any],
    output_bindings: dict[str, Any],
    generated_at: str,
) -> dict[str, Any]:
    """Build CompilerManifestV1 for a production-valid runtime snapshot.

    Test-only or drifted snapshots are rejected here (fail closed): a manifest can only be
    produced for a snapshot that passes authoritative environment validation.
    """
    snapshot_errors = validate_compiler_runtime_snapshot(runtime_snapshot)
    if snapshot_errors:
        raise RuntimeSnapshotError(snapshot_errors)
    if not _valid_rfc3339(generated_at):
        raise RuntimeSnapshotError(["compiler_manifest_generated_at_invalid"])
    compiler = runtime_snapshot["hashed_fields"]["compiler"]
    manifest: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA,
        "manifest_version": MANIFEST_VERSION,
        "manifest_id": "cm_0000000000000000",
        "manifest_sha256": "0" * 64,
        "compiler": {
            "compiler_id": compiler["compiler_id"],
            "version": compiler["version"],
            "rule_set_version": compiler["rule_set_version"],
            "manifest_version": compiler["manifest_version"],
            "implementation_sha256": compiler["implementation_sha256"],
        },
        "runtime_snapshot": runtime_snapshot_reference(runtime_snapshot),
        "input_bindings": copy.deepcopy(input_bindings),
        "output_bindings": copy.deepcopy(output_bindings),
        "audit": {"generated_at": generated_at},
    }
    errors = schema_errors(MANIFEST_SCHEMA, manifest)
    if errors:
        raise RuntimeSnapshotError(
            ["compiler_manifest_invalid"] + ["schema:" + error for error in errors]
        )
    forbidden = _forbidden_errors(manifest, "compiler_manifest_forbidden_content:")
    if forbidden:
        raise RuntimeSnapshotError(["compiler_manifest_invalid"] + forbidden)
    manifest["manifest_sha256"] = compiler_manifest_sha256(manifest)
    manifest["manifest_id"] = derive_compiler_manifest_id(manifest)
    return manifest


# ---------------------------------------------------------------------------
# Shared validation helpers
# ---------------------------------------------------------------------------


def _valid_rfc3339(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _forbidden_errors(value: Any, code_prefix: str, path: str = "") -> list[str]:
    errors: list[str] = []
    if isinstance(value, str):
        if _FORBIDDEN_CONTENT_RE.search(value):
            errors.append(code_prefix + (path or "$"))
    elif isinstance(value, dict):
        for key, item in value.items():
            child = f"{path}.{key}" if path else str(key)
            errors.extend(_forbidden_errors(item, code_prefix, child))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            errors.extend(_forbidden_errors(item, code_prefix, f"{path}[{index}]"))
    return errors


def _contains_forbidden_freeze_binding(value: Any) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"freeze_v2_sha256", "freeze_v3_sha256", "freeze_sha256",
                       "contract_freeze_sha256"}:
                return True
            if _contains_forbidden_freeze_binding(item):
                return True
    elif isinstance(value, list):
        return any(_contains_forbidden_freeze_binding(item) for item in value)
    return False


def _add_environment_mismatch(errors: list[str]) -> None:
    if any(error.startswith("runtime_snapshot_environment_mismatch:") for error in errors):
        errors.append("environment_mismatch")


# ---------------------------------------------------------------------------
# Snapshot validation
# ---------------------------------------------------------------------------


def _snapshot_errors(snapshot: Any, current: dict[str, Any]) -> list[str]:
    if not isinstance(snapshot, dict):
        return ["runtime_snapshot_missing"]
    errors: list[str] = []
    if snapshot.get("schema_version") != SNAPSHOT_SCHEMA:
        errors.append("runtime_snapshot_schema_version_unsupported")
    if snapshot.get("snapshot_version") != SNAPSHOT_VERSION:
        errors.append("runtime_snapshot_format_version_unsupported")
    schema_errs = schema_errors(SNAPSHOT_SCHEMA, snapshot)
    if schema_errs:
        return sorted(set(errors + ["schema:" + error for error in schema_errs]))
    hashed = snapshot["hashed_fields"]
    try:
        computed_sha = compiler_runtime_snapshot_sha256(snapshot)
        computed_id = derive_runtime_snapshot_id(snapshot)
    except (KeyError, TypeError, ValueError):
        return sorted(set(errors + ["runtime_snapshot_hash_uncomputable"]))
    if snapshot["snapshot_sha256"] != computed_sha:
        errors.append("runtime_snapshot_hash_mismatch")
    if snapshot["snapshot_id"] != computed_id:
        errors.append("runtime_snapshot_id_mismatch")
    if hashed["capture_source"] != PRODUCTION_CAPTURE_SOURCE:
        errors.append("runtime_snapshot_capture_source_not_production")
    meta = snapshot["non_hashed_metadata"]
    if meta["classification"] != "non_semantic_display_only":
        errors.append("runtime_snapshot_non_hashed_classification_invalid")
    if not _valid_rfc3339(meta["captured_at_utc"]):
        errors.append("runtime_snapshot_captured_at_invalid")

    python_block = hashed["python"]
    if python_block["implementation"] not in PYTHON_IMPLEMENTATIONS:
        errors.append("runtime_snapshot_python_implementation_unsupported")
    target = hashed["target"]
    expected_abi = TARGET_ABI_BY_PLATFORM.get((target["os"], target["arch"]))
    if expected_abi is None or target["abi"] != expected_abi:
        errors.append("runtime_snapshot_target_invalid")
    toolchain = hashed["toolchain"]
    if (
        toolchain["applicable"] is not False
        or toolchain["reason"] != TOOLCHAIN_NOT_APPLICABLE_REASON
        or toolchain["name"] is not None
        or toolchain["version"] is not None
        or toolchain["target"] is not None
        or toolchain["flags"]
    ):
        errors.append("runtime_snapshot_toolchain_invalid")
    dependencies = hashed["dependencies"]
    packages = dependencies["packages"]
    names = [pkg["name"] for pkg in packages]
    if len(set(names)) != len(names):
        errors.append("runtime_snapshot_dependency_duplicate")
    if set(names) - set(CRITICAL_DEPENDENCIES):
        errors.append("runtime_snapshot_dependency_unknown")
    if set(CRITICAL_DEPENDENCIES) - set(names):
        errors.append("runtime_snapshot_dependency_missing")
    if names != list(CRITICAL_DEPENDENCIES):
        errors.append("runtime_snapshot_dependency_set_or_order_invalid")
    compiler = hashed["compiler"]
    if compiler["compiler_id"] != COMPILER_ID:
        errors.append("runtime_snapshot_compiler_id_invalid")
    if compiler["version"] not in KNOWN_COMPILER_VERSIONS:
        errors.append("runtime_snapshot_compiler_version_unknown")
    if compiler["rule_set_version"] not in KNOWN_RULE_SET_VERSIONS:
        errors.append("runtime_snapshot_rule_set_version_unknown")
    if compiler["manifest_version"] not in KNOWN_MANIFEST_VERSIONS:
        errors.append("runtime_snapshot_manifest_version_unknown")
    serializer = hashed["canonical_serializer"]
    if (
        serializer["id"] != CANONICAL_JSON_ID
        or serializer["version"] != CANONICAL_JSON_VERSION
        or serializer["domain_separation"] != CANONICAL_DOMAIN_SEPARATION
    ):
        errors.append("runtime_snapshot_serializer_unknown")
    bundle = hashed["schema_bundle"]
    if bundle["bundle_version"] not in KNOWN_SCHEMA_BUNDLE_VERSIONS:
        errors.append("runtime_snapshot_schema_bundle_version_unknown")
    expected_entries = [(name, version, path) for name, version, path in SCHEMA_BUNDLE_ENTRIES]
    actual_entries = [
        (entry["name"], entry["version"], entry["file"]) for entry in bundle["schemas"]
    ]
    if actual_entries != expected_entries:
        errors.append("runtime_snapshot_schema_bundle_invalid")
    try:
        recomputed_bundle = domain_sha256(
            "ContractSchemaBundleV1",
            {"bundle_version": bundle["bundle_version"], "schemas": bundle["schemas"]},
        )
    except (KeyError, TypeError):
        recomputed_bundle = None
    if recomputed_bundle != bundle["bundle_sha256"]:
        errors.append("runtime_snapshot_schema_bundle_hash_mismatch")
    expected_impl_paths = list(COMPILER_IMPLEMENTATION_FILES)
    actual_impl_paths = [item["path"] for item in compiler["implementation_files"]]
    if actual_impl_paths != expected_impl_paths:
        errors.append("runtime_snapshot_compiler_implementation_files_invalid")
    recomputed_impl = domain_sha256(
        "CompilerImplementationV1", {"files": compiler["implementation_files"]}
    )
    if recomputed_impl != compiler["implementation_sha256"]:
        errors.append("runtime_snapshot_compiler_implementation_hash_mismatch")

    path_checks = [("dependencies.lockfile.path", dependencies["lockfile"]["path"])]
    for index, entry in enumerate(bundle["schemas"]):
        path_checks.append((f"schema_bundle.schemas[{index}].file", entry["file"]))
    for index, item in enumerate(compiler["implementation_files"]):
        path_checks.append((f"compiler.implementation_files[{index}].path", item["path"]))
    for where, path in path_checks:
        if not _safe_relative_path(path):
            errors.append("runtime_snapshot_unsafe_path:" + where)

    cur = current["hashed_fields"]
    for key in ("implementation", "version", "abi_tag", "cache_tag"):
        if python_block[key] != cur["python"][key]:
            errors.append("runtime_snapshot_environment_mismatch:python." + key)
    for key in ("os", "arch", "output_dependency"):
        if hashed["host"][key] != cur["host"][key]:
            errors.append("runtime_snapshot_environment_mismatch:host." + key)
    if target["selection"] == "documented_host_default":
        for key in ("selection", "os", "arch", "abi", "output_dependency"):
            if target[key] != cur["target"][key]:
                errors.append("runtime_snapshot_environment_mismatch:target." + key)
    for key in ("applicable", "reason", "name", "version", "target", "flags"):
        if toolchain[key] != cur["toolchain"][key]:
            errors.append("runtime_snapshot_environment_mismatch:toolchain." + key)
    for key in ("path", "sha256"):
        if dependencies["lockfile"][key] != cur["dependencies"]["lockfile"][key]:
            errors.append("runtime_snapshot_environment_mismatch:dependencies.lockfile." + key)
    cur_pkgs = {pkg["name"]: pkg for pkg in cur["dependencies"]["packages"]}
    snap_pkgs: dict[str, dict[str, Any]] = {}
    for pkg in packages:
        snap_pkgs.setdefault(pkg["name"], pkg)
    for name in CRITICAL_DEPENDENCIES:
        snap_pkg = snap_pkgs.get(name)
        cur_pkg = cur_pkgs.get(name)
        if snap_pkg is None or cur_pkg is None:
            continue
        for key in ("version", "source"):
            if snap_pkg[key] != cur_pkg[key]:
                errors.append(
                    "runtime_snapshot_environment_mismatch:dependencies.packages."
                    + name
                    + "."
                    + key
                )
    for key in ("id", "version", "domain_separation", "implementation_sha256"):
        if serializer[key] != cur["canonical_serializer"][key]:
            errors.append("runtime_snapshot_environment_mismatch:canonical_serializer." + key)
    cur_bundle = cur["schema_bundle"]
    if bundle["bundle_version"] != cur_bundle["bundle_version"]:
        errors.append("runtime_snapshot_environment_mismatch:schema_bundle.bundle_version")
    if bundle["bundle_sha256"] != cur_bundle["bundle_sha256"]:
        errors.append("runtime_snapshot_environment_mismatch:schema_bundle.bundle_sha256")
    cur_entries = {entry["name"]: entry for entry in cur_bundle["schemas"]}
    for entry in bundle["schemas"]:
        cur_entry = cur_entries.get(entry["name"])
        if cur_entry is None:
            continue
        if entry["version"] != cur_entry["version"] or entry["file"] != cur_entry["file"]:
            errors.append("runtime_snapshot_environment_mismatch:schema_bundle." + entry["name"])
        if entry["sha256"] != cur_entry["sha256"]:
            errors.append(
                "runtime_snapshot_environment_mismatch:schema_bundle." + entry["name"] + ".sha256"
            )
    cur_compiler = cur["compiler"]
    for key in _compiler_identity_fields():
        if compiler[key] != cur_compiler[key]:
            errors.append("runtime_snapshot_environment_mismatch:compiler." + key)
    if compiler["implementation_files"] != cur_compiler["implementation_files"]:
        errors.append("runtime_snapshot_environment_mismatch:compiler.implementation_files")
    _add_environment_mismatch(errors)
    errors.extend(_forbidden_errors(snapshot, "runtime_snapshot_forbidden_content:"))
    return sorted(set(errors))


def validate_compiler_runtime_snapshot(snapshot: Any) -> list[str]:
    """Authoritative snapshot validation against the current real environment."""
    try:
        current = capture_runtime_snapshot()
    except RuntimeSnapshotError as exc:
        return sorted(
            set(["runtime_snapshot_current_environment_unavailable"] + exc.reason_codes)
        )
    return _snapshot_errors(snapshot, current)


def validate_replay_environment(runtime_snapshot: Any) -> list[str]:
    """Replay gate: validate a stored snapshot against the current environment.

    Any non-empty result (including `environment_mismatch`) MUST map to a reject /
    unsupported / not_run state; replay must never turn an environment mismatch into PASS.
    """
    return validate_compiler_runtime_snapshot(runtime_snapshot)


# ---------------------------------------------------------------------------
# Manifest validation
# ---------------------------------------------------------------------------


def _manifest_artifact_errors(manifest: dict[str, Any], artifacts: Any) -> list[str]:
    if not isinstance(artifacts, dict):
        return ["compiler_manifest_artifacts_missing"]
    errors: list[str] = []
    inputs = manifest["input_bindings"]
    outputs = manifest["output_bindings"]

    def missing(key: str) -> None:
        errors.append("compiler_manifest_artifacts_missing:" + key)

    job_id = artifacts.get("job_id")
    if job_id is None:
        missing("job_id")
    elif inputs["job_id"] != job_id:
        errors.append("compiler_manifest_input_binding_mismatch:job_id")
    binary_sha = artifacts.get("binary_sha256")
    if binary_sha is None:
        missing("binary_sha256")
    elif inputs["binary_sha256"] != binary_sha:
        errors.append("compiler_manifest_input_binding_mismatch:binary_sha256")
    fingerprint = artifacts.get("input_request_fingerprint")
    if fingerprint is None:
        missing("input_request_fingerprint")
    elif inputs["input_request_fingerprint"] != fingerprint:
        errors.append("compiler_manifest_input_binding_mismatch:input_request_fingerprint")
    user_intent_sha = artifacts.get("user_intent_sha256")
    if user_intent_sha is None:
        missing("user_intent_sha256")
    elif inputs["user_intent_sha256"] != user_intent_sha:
        errors.append("compiler_manifest_input_binding_mismatch:user_intent_sha256")
    facts = artifacts.get("deterministic_facts")
    facts_sha = facts.get("sha256") if isinstance(facts, dict) else None
    if not isinstance(facts_sha, str):
        facts_sha = artifacts.get("deterministic_facts_sha256")
    if not isinstance(facts_sha, str):
        missing("deterministic_facts")
    elif inputs["deterministic_facts_sha256"] != facts_sha:
        errors.append("compiler_manifest_input_binding_mismatch:deterministic_facts_sha256")
    policy_pack = artifacts.get("policy_pack")
    approval = artifacts.get("approval_record")
    if not isinstance(policy_pack, dict):
        missing("policy_pack")
    else:
        if inputs["policy_id"] != policy_pack.get("policy_id"):
            errors.append("compiler_manifest_input_binding_mismatch:policy_id")
        if inputs["policy_version"] != policy_pack.get("policy_version"):
            errors.append("compiler_manifest_input_binding_mismatch:policy_version")
        if inputs["policy_sha256"] != policy_pack_sha256(policy_pack):
            errors.append("compiler_manifest_input_binding_mismatch:policy_sha256")
    if not isinstance(approval, dict):
        missing("approval_record")
    elif inputs["approval_record_sha256"] != policy_approval_record_sha256(approval):
        errors.append("compiler_manifest_input_binding_mismatch:approval_record_sha256")
    input_hashes = artifacts.get("input_hashes")
    if not isinstance(input_hashes, dict):
        missing("input_hashes")
    else:
        param_sha = input_hashes.get("parameter_schema_sha256")
        tmpl_sha = input_hashes.get("case_templates_sha256")
        if not isinstance(param_sha, str):
            missing("input_hashes.parameter_schema_sha256")
        elif inputs["parameter_schema_sha256"] != param_sha:
            errors.append("compiler_manifest_input_binding_mismatch:parameter_schema_sha256")
        if not isinstance(tmpl_sha, str):
            missing("input_hashes.case_templates_sha256")
        elif inputs["case_templates_sha256"] != tmpl_sha:
            errors.append("compiler_manifest_input_binding_mismatch:case_templates_sha256")
    contract_bytes = artifacts.get("contract_bytes")
    if isinstance(contract_bytes, (bytes, bytearray)):
        if outputs["contract_sha256"] != _sha_bytes(bytes(contract_bytes)):
            errors.append("compiler_manifest_output_binding_mismatch:contract_sha256")
    else:
        missing("contract_bytes")
    case_set_sha = artifacts.get("case_set_v3_sha256")
    if case_set_sha is None:
        missing("case_set_v3_sha256")
    elif outputs["case_set_v3_sha256"] != case_set_sha:
        errors.append("compiler_manifest_output_binding_mismatch:case_set_v3_sha256")
    execution_sha = artifacts.get("execution_case_set_sha256")
    if execution_sha is None:
        missing("execution_case_set_sha256")
    elif outputs["execution_case_set_sha256"] != execution_sha:
        errors.append("compiler_manifest_output_binding_mismatch:execution_case_set_sha256")
    return sorted(set(errors))


def _manifest_errors(
    manifest: Any, snapshot: Any, artifacts: Any, current: dict[str, Any]
) -> list[str]:
    if not isinstance(manifest, dict):
        return ["compiler_manifest_missing"]
    errors: list[str] = []
    if not isinstance(manifest.get("runtime_snapshot"), dict):
        errors.append("runtime_snapshot_missing")
    if manifest.get("schema_version") != MANIFEST_SCHEMA:
        errors.append("compiler_manifest_schema_version_unsupported")
        errors.extend("schema:" + error for error in schema_errors(MANIFEST_SCHEMA, manifest))
        return sorted(set(errors))
    schema_errs = schema_errors(MANIFEST_SCHEMA, manifest)
    if schema_errs:
        return sorted(set(errors + ["schema:" + error for error in schema_errs]))
    if manifest["manifest_version"] not in KNOWN_MANIFEST_VERSIONS:
        errors.append("compiler_manifest_version_unknown")
    compiler = manifest["compiler"]
    if compiler["version"] not in KNOWN_COMPILER_VERSIONS:
        errors.append("compiler_manifest_compiler_version_unknown")
    if compiler["rule_set_version"] not in KNOWN_RULE_SET_VERSIONS:
        errors.append("compiler_manifest_rule_set_version_unknown")
    if compiler["manifest_version"] not in KNOWN_MANIFEST_VERSIONS:
        errors.append("compiler_manifest_manifest_version_unknown")
    if compiler["manifest_version"] != manifest["manifest_version"]:
        errors.append("compiler_manifest_self_version_mismatch")
    if manifest["manifest_sha256"] != compiler_manifest_sha256(manifest):
        errors.append("compiler_manifest_hash_mismatch")
    if manifest["manifest_id"] != derive_compiler_manifest_id(manifest):
        errors.append("compiler_manifest_id_mismatch")
    if not _valid_rfc3339(manifest["audit"]["generated_at"]):
        errors.append("compiler_manifest_generated_at_invalid")
    cur_compiler = current["hashed_fields"]["compiler"]
    for key in _compiler_identity_fields():
        if compiler[key] != cur_compiler[key]:
            errors.append("compiler_manifest_compiler_mismatch:" + key)
    if not isinstance(snapshot, dict):
        errors.append("runtime_snapshot_missing")
    else:
        errors.extend(_snapshot_errors(snapshot, current))
        expected_ref = _snapshot_reference_or_none(snapshot)
        if expected_ref is None:
            errors.append("runtime_snapshot_missing")
        elif manifest["runtime_snapshot"] != expected_ref:
            errors.append("compiler_manifest_snapshot_ref_mismatch")
        snap_compiler = None
        if isinstance(snapshot.get("hashed_fields"), dict):
            snap_compiler = snapshot["hashed_fields"].get("compiler")
        if isinstance(snap_compiler, dict):
            for key in _compiler_identity_fields():
                if compiler[key] != snap_compiler.get(key):
                    errors.append("compiler_manifest_snapshot_compiler_mismatch:" + key)
        target = None
        if isinstance(snapshot.get("hashed_fields"), dict):
            target = snapshot["hashed_fields"].get("target")
        facts = artifacts.get("facts") if isinstance(artifacts, dict) else None
        if (
            isinstance(target, dict)
            and target.get("selection") == "explicit_target"
            and isinstance(facts, dict)
        ):
            facts_arch = facts.get("architecture")
            if isinstance(facts_arch, str) and target.get("arch") != facts_arch:
                errors.append("compiler_manifest_target_facts_mismatch")
    errors.extend(_forbidden_errors(manifest, "compiler_manifest_forbidden_content:"))
    errors.extend(_manifest_artifact_errors(manifest, artifacts))
    return sorted(set(errors))


def validate_compiler_manifest(
    manifest: Any, runtime_snapshot: Any, artifacts: Any = None
) -> list[str]:
    """Authoritative manifest validation (requires snapshot + bound artifacts)."""
    try:
        current = capture_runtime_snapshot()
    except RuntimeSnapshotError as exc:
        return sorted(
            set(["runtime_snapshot_current_environment_unavailable"] + exc.reason_codes)
        )
    return _manifest_errors(manifest, runtime_snapshot, artifacts, current)


# ---------------------------------------------------------------------------
# ContractInstantiationRecordV2 validation
# ---------------------------------------------------------------------------


def _record_v2_errors(
    record: Any,
    artifacts: Any,
    snapshot: Any,
    manifest: Any,
    current: dict[str, Any],
) -> list[str]:
    if not isinstance(record, dict):
        return ["instantiation_record_missing"]
    if record.get("schema_version") != RECORD_V2_SCHEMA:
        errors: list[str] = []
        if record.get("schema_version") == RECORD_V1_SCHEMA:
            errors.append("instantiation_record_v2_required")
            errors.append("legacy_v1_record_rejected")
        else:
            errors.append("instantiation_record_version_unsupported")
        errors.extend("schema:" + error for error in schema_errors(RECORD_V2_SCHEMA, record))
        return sorted(set(errors))
    pre_errors: list[str] = []
    if not isinstance(record.get("runtime_snapshot"), dict):
        pre_errors.append("runtime_snapshot_missing")
    if not isinstance(record.get("compiler_manifest"), dict):
        pre_errors.append("compiler_manifest_missing")
    schema_errs = schema_errors(RECORD_V2_SCHEMA, record)
    if schema_errs:
        return sorted(set(pre_errors + ["schema:" + error for error in schema_errs]))
    errors = list(pre_errors)
    if record["instantiation_record_id"] != derive_instantiation_record_v2_id(record):
        errors.append("instantiation_record_id_mismatch")
    policy = record["policy"]
    selection = record["template_selection"]
    if (
        selection["policy_id"] != policy["policy_id"]
        or selection["policy_version"] != policy["policy_version"]
        or selection["unique_match"] is not True
    ):
        errors.append("template_selection_policy_binding_mismatch")
    if record["validation_state"]["status"] != "passed":
        errors.append("instantiation_not_passed")
    if record["validation_state"]["reason_codes"]:
        errors.append("instantiation_has_reason_codes")
    if record["ai_suggestions"]["binding"] != "non_binding":
        errors.append("ai_suggestions_must_be_non_binding")
    oracle = record["oracle_profile"]
    if (
        oracle["profile_id"] != "OracleExitV1"
        or oracle["profile_version"] != 1
        or oracle["profile_sha256"] != ORACLE_EXIT_PROFILE_SHA256
    ):
        errors.append("oracle_profile_binding_invalid")
    if _contains_forbidden_freeze_binding(record):
        errors.append("instantiation_record_must_not_bind_freeze")
    input_hashes = record["input_hashes"]
    output_hashes = record["output_hashes"]
    if (
        input_hashes["binary_sha256"] != record["binary_sha256"]
        or input_hashes["user_intent_sha256"] != record["user_intent_sha256"]
        or input_hashes["deterministic_facts_sha256"] != record["deterministic_facts"]["sha256"]
    ):
        errors.append("instantiation_record_input_hashes_mismatch")
    if (
        output_hashes["contract_sha256"] != record["contract_sha256"]
        or output_hashes["case_set_v3_sha256"] != record["case_set_v3_sha256"]
        or output_hashes["execution_case_set_sha256"] != record["execution_case_set_sha256"]
    ):
        errors.append("instantiation_record_output_hashes_mismatch")
    compiler = record["compiler"]
    if compiler["compiler_id"] != COMPILER_ID:
        errors.append("instantiation_record_compiler_id_invalid")
    if compiler["version"] not in KNOWN_COMPILER_VERSIONS:
        errors.append("instantiation_record_compiler_version_unknown")
    if compiler["rule_set_version"] not in KNOWN_RULE_SET_VERSIONS:
        errors.append("instantiation_record_rule_set_version_unknown")
    if compiler["manifest_version"] not in KNOWN_MANIFEST_VERSIONS:
        errors.append("instantiation_record_manifest_version_unknown")
    cur_compiler = current["hashed_fields"]["compiler"]
    for key in _compiler_identity_fields():
        if compiler[key] != cur_compiler[key]:
            errors.append("instantiation_record_compiler_mismatch:" + key)
    if not isinstance(snapshot, dict):
        errors.append("runtime_snapshot_missing")
    else:
        errors.extend(_snapshot_errors(snapshot, current))
        ref = _snapshot_reference_or_none(snapshot)
        if ref is None:
            errors.append("runtime_snapshot_missing")
        elif record["runtime_snapshot"] != ref:
            errors.append("instantiation_record_snapshot_ref_mismatch")
        snap_compiler = None
        if isinstance(snapshot.get("hashed_fields"), dict):
            snap_compiler = snapshot["hashed_fields"].get("compiler")
        if isinstance(snap_compiler, dict):
            for key in _compiler_identity_fields():
                if compiler[key] != snap_compiler.get(key):
                    errors.append("instantiation_record_snapshot_compiler_mismatch:" + key)
    if not isinstance(manifest, dict):
        errors.append("compiler_manifest_missing")
    else:
        errors.extend(_manifest_errors(manifest, snapshot, artifacts, current))
        mref = _manifest_reference_or_none(manifest)
        if mref is None:
            errors.append("compiler_manifest_missing")
        elif record["compiler_manifest"] != mref:
            errors.append("instantiation_record_manifest_ref_mismatch")
        man_compiler = manifest.get("compiler")
        if isinstance(man_compiler, dict):
            for key in _compiler_identity_fields():
                if compiler[key] != man_compiler.get(key):
                    errors.append("instantiation_record_manifest_compiler_mismatch:" + key)
    if isinstance(artifacts, dict):
        contract_bytes = artifacts.get("contract_bytes")
        if isinstance(contract_bytes, (bytes, bytearray)):
            if _sha_bytes(bytes(contract_bytes)) != record["contract_sha256"]:
                errors.append("contract_sha256_mismatch")
        else:
            errors.append("contract_bytes_missing")
        for key in ("case_set_v3_sha256", "execution_case_set_sha256", "binary_sha256",
                    "user_intent_sha256"):
            expected = artifacts.get(key)
            if expected is not None and record.get(key) != expected:
                errors.append(key + "_mismatch")
        job_id = artifacts.get("job_id")
        if job_id is not None and record["job_id"] != job_id:
            errors.append("record_job_id_mismatch")
        fingerprint = artifacts.get("input_request_fingerprint")
        if fingerprint is not None and record["input_request_fingerprint"] != fingerprint:
            errors.append("record_input_request_fingerprint_mismatch")
        facts = artifacts.get("deterministic_facts")
        if (
            isinstance(facts, dict)
            and facts.get("sha256") != record["deterministic_facts"]["sha256"]
        ):
            errors.append("deterministic_facts_sha256_mismatch")
        policy_pack = artifacts.get("policy_pack")
        if isinstance(policy_pack, dict):
            if policy_pack_sha256(policy_pack) != policy["policy_sha256"]:
                errors.append("policy_sha256_mismatch")
        approval = artifacts.get("approval_record")
        if isinstance(approval, dict):
            if policy_approval_record_sha256(approval) != policy["approval_record_sha256"]:
                errors.append("approval_record_sha256_mismatch")
        artifact_input_hashes = artifacts.get("input_hashes")
        if isinstance(artifact_input_hashes, dict):
            for key in ("parameter_schema_sha256", "case_templates_sha256"):
                expected_value = artifact_input_hashes.get(key)
                if expected_value is not None and input_hashes.get(key) != expected_value:
                    errors.append("input_hashes_" + key + "_mismatch")
    else:
        errors.append("instantiation_artifacts_missing")
    errors.extend(_forbidden_errors(record, "instantiation_record_forbidden_content:"))
    return sorted(set(errors))


def validate_instantiation_record_v2(
    record: Any,
    artifacts: Any = None,
    *,
    runtime_snapshot: Any = None,
    compiler_manifest: Any = None,
) -> list[str]:
    """Authoritative ContractInstantiationRecordV2 validation (rejects V1)."""
    snapshot = runtime_snapshot
    manifest = compiler_manifest
    if isinstance(artifacts, dict):
        if snapshot is None:
            snapshot = artifacts.get("runtime_snapshot")
        if manifest is None:
            manifest = artifacts.get("compiler_manifest")
    try:
        current = capture_runtime_snapshot()
    except RuntimeSnapshotError as exc:
        return sorted(
            set(["runtime_snapshot_current_environment_unavailable"] + exc.reason_codes)
        )
    return _record_v2_errors(record, artifacts, snapshot, manifest, current)


# ---------------------------------------------------------------------------
# RepairContractFreezeV3 validation
# ---------------------------------------------------------------------------


def _freeze_v3_errors(
    freeze: Any,
    artifacts: Any,
    trust_context: Any,
    now: str | None,
    snapshot: Any,
    manifest: Any,
    current: dict[str, Any],
) -> list[str]:
    if not isinstance(freeze, dict):
        return ["freeze_missing"]
    if freeze.get("schema_version") != FREEZE_V3_SCHEMA:
        errors: list[str] = []
        if freeze.get("schema_version") == FREEZE_V2_SCHEMA:
            errors.append("freeze_v3_required")
            errors.append("legacy_v2_freeze_rejected")
        else:
            errors.append("freeze_version_unsupported")
        errors.extend("schema:" + error for error in schema_errors(FREEZE_V3_SCHEMA, freeze))
        return sorted(set(errors))
    pre_errors: list[str] = []
    if not isinstance(freeze.get("runtime_snapshot"), dict):
        pre_errors.append("runtime_snapshot_missing")
    if not isinstance(freeze.get("compiler_manifest"), dict):
        pre_errors.append("compiler_manifest_missing")
    if freeze.get("policy_version_tag") != FREEZE_V3_VERSION_TAG:
        pre_errors.append("freeze_version_tag_invalid")
    if freeze.get("lifecycle_state") != "frozen":
        pre_errors.append("freeze_lifecycle_state_invalid")
    schema_errs = schema_errors(FREEZE_V3_SCHEMA, freeze)
    if schema_errs:
        return sorted(set(pre_errors + ["schema:" + error for error in schema_errs]))
    errors = list(pre_errors)
    if freeze["policy_version_tag"] != FREEZE_V3_VERSION_TAG:
        errors.append("freeze_version_tag_invalid")
    if freeze["lifecycle_state"] != "frozen":
        errors.append("freeze_lifecycle_state_invalid")
    if freeze["invalidated"] is not None:
        errors.append("freeze_invalidated")
    oracle = freeze["oracle_profile"]
    if (
        oracle["profile_id"] != "OracleExitV1"
        or oracle["profile_version"] != 1
        or oracle["profile_sha256"] != ORACLE_EXIT_PROFILE_SHA256
    ):
        errors.append("oracle_profile_binding_invalid")
    artifact_map = artifacts if isinstance(artifacts, dict) else {}
    if not isinstance(artifacts, dict):
        errors.append("freeze_artifacts_missing")
    common_required = (
        "contract_bytes",
        "binary_sha256",
        "case_set_v3_sha256",
        "execution_case_set_sha256",
        "oracle_profile",
    )
    for key in common_required:
        if key not in artifact_map:
            errors.append("freeze_artifact_missing:" + key)
    mode = freeze["authorization_mode"]
    if mode == "policy_authorized_auto":
        auto_required = (
            "policy_pack",
            "approval_record",
            "instantiation_record",
            "job_id",
            "input_request_fingerprint",
            "user_intent_sha256",
            "deterministic_facts",
        )
        for key in auto_required:
            if key not in artifact_map:
                errors.append("freeze_artifact_missing:" + key)
    compiler = freeze["compiler"]
    if compiler["compiler_id"] != COMPILER_ID:
        errors.append("freeze_compiler_id_invalid")
    if compiler["version"] not in KNOWN_COMPILER_VERSIONS:
        errors.append("freeze_compiler_version_unknown")
    if compiler["rule_set_version"] not in KNOWN_RULE_SET_VERSIONS:
        errors.append("freeze_rule_set_version_unknown")
    if compiler["manifest_version"] not in KNOWN_MANIFEST_VERSIONS:
        errors.append("freeze_manifest_version_unknown")
    cur_compiler = current["hashed_fields"]["compiler"]
    for key in _compiler_identity_fields():
        if compiler[key] != cur_compiler[key]:
            errors.append("freeze_compiler_mismatch:" + key)
    if not isinstance(snapshot, dict):
        errors.append("runtime_snapshot_missing")
    else:
        errors.extend(_snapshot_errors(snapshot, current))
        ref = _snapshot_reference_or_none(snapshot)
        if ref is None:
            errors.append("runtime_snapshot_missing")
        elif freeze["runtime_snapshot"] != ref:
            errors.append("freeze_snapshot_ref_mismatch")
        snap_compiler = None
        if isinstance(snapshot.get("hashed_fields"), dict):
            snap_compiler = snapshot["hashed_fields"].get("compiler")
        if isinstance(snap_compiler, dict):
            for key in _compiler_identity_fields():
                if compiler[key] != snap_compiler.get(key):
                    errors.append("freeze_snapshot_compiler_mismatch:" + key)
    if not isinstance(manifest, dict):
        errors.append("compiler_manifest_missing")
    else:
        errors.extend(_manifest_errors(manifest, snapshot, artifacts, current))
        mref = _manifest_reference_or_none(manifest)
        if mref is None:
            errors.append("compiler_manifest_missing")
        elif freeze["compiler_manifest"] != mref:
            errors.append("freeze_manifest_ref_mismatch")
        man_compiler = manifest.get("compiler")
        if isinstance(man_compiler, dict):
            for key in _compiler_identity_fields():
                if compiler[key] != man_compiler.get(key):
                    errors.append("freeze_manifest_compiler_mismatch:" + key)
    contract_bytes = artifact_map.get("contract_bytes")
    if isinstance(contract_bytes, (bytes, bytearray)):
        raw = bytes(contract_bytes)
        if _sha_bytes(raw) != freeze["contract_sha256"]:
            errors.append("contract_sha256_mismatch")
        try:
            contract = json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001 - malformed contract bytes are fail-closed
            errors.append("contract_bytes_invalid_json")
            contract = None
        if isinstance(contract, dict):
            if contract.get("contract_id") != freeze["contract_id"]:
                errors.append("contract_id_mismatch")
            if contract.get("binary_sha256") != freeze["binary_sha256"]:
                errors.append("contract_binary_sha256_mismatch")
            if contract.get("case_set_sha256") != freeze["execution_case_set_sha256"]:
                errors.append("contract_execution_case_set_sha256_mismatch")
    else:
        errors.append("contract_bytes_missing")
    for key in ("binary_sha256", "case_set_v3_sha256", "execution_case_set_sha256"):
        expected_value = artifact_map.get(key)
        if expected_value is not None and expected_value != freeze.get(key):
            errors.append(key + "_mismatch")
    oracle_profile_artifact = artifact_map.get("oracle_profile")
    if isinstance(oracle_profile_artifact, dict):
        if (
            oracle_semantics.oracle_profile_sha256(oracle_profile_artifact)
            != oracle["profile_sha256"]
        ):
            errors.append("oracle_profile_sha256_mismatch")
    else:
        errors.append("oracle_profile_missing")
    if mode == "policy_authorized_auto":
        auth = freeze["policy_authorization"]
        if auth["instantiation_record_schema_version"] != RECORD_V2_SCHEMA:
            errors.append("freeze_instantiation_record_version_not_v2")
        if (
            auth["instantiation_record_sha256"] == auth["approval_record_sha256"]
            or auth["instantiation_record_sha256"] == auth["policy_sha256"]
        ):
            errors.append("policy_authorization_hash_collision")
        freeze_block = freeze["freeze"]
        if (
            freeze_block["frozen_by"] != "system:contract-compiler"
            or freeze_block["approval_kind"] != "policy_authorized_auto"
        ):
            errors.append("freeze_auto_fields_invalid")
        if freeze_block["compiler_version"] != compiler["version"]:
            errors.append("freeze_compiler_version_mismatch")
        record = artifact_map.get("instantiation_record")
        if not isinstance(record, dict):
            errors.append("instantiation_record_missing")
        else:
            record_errors = _record_v2_errors(record, artifacts, snapshot, manifest, current)
            errors.extend("instantiation:" + error for error in record_errors)
            if record.get("schema_version") == RECORD_V2_SCHEMA:
                if instantiation_record_v2_sha256(record) != auth["instantiation_record_sha256"]:
                    errors.append("instantiation_record_sha256_mismatch")
                rec_policy = record["policy"]
                if (
                    rec_policy["policy_id"] != auth["policy_id"]
                    or rec_policy["policy_version"] != auth["policy_version"]
                    or rec_policy["policy_sha256"] != auth["policy_sha256"]
                    or rec_policy["approval_record_sha256"] != auth["approval_record_sha256"]
                ):
                    errors.append("record_policy_binding_mismatch")
                if record["job_id"] != artifact_map.get("job_id"):
                    errors.append("record_job_id_mismatch")
                if record["binary_sha256"] != freeze["binary_sha256"]:
                    errors.append("record_binary_sha256_mismatch")
                if record["input_request_fingerprint"] != artifact_map.get(
                    "input_request_fingerprint"
                ):
                    errors.append("record_input_request_fingerprint_mismatch")
                if record["case_set_v3_sha256"] != freeze["case_set_v3_sha256"]:
                    errors.append("record_case_set_v3_sha256_mismatch")
                if record["execution_case_set_sha256"] != freeze["execution_case_set_sha256"]:
                    errors.append("record_execution_case_set_sha256_mismatch")
                if record["contract_sha256"] != freeze["contract_sha256"]:
                    errors.append("record_contract_sha256_mismatch")
                req = freeze["requirements_binding"]
                if (
                    req["user_intent_sha256"] != record["user_intent_sha256"]
                    or req["deterministic_facts_sha256"]
                    != record["deterministic_facts"]["sha256"]
                ):
                    errors.append("requirements_binding_mismatch")
            else:
                errors.append("freeze_requires_instantiation_record_v2")
        policy_pack = artifact_map.get("policy_pack")
        approval = artifact_map.get("approval_record")
        if isinstance(policy_pack, dict) and isinstance(approval, dict):
            if auth["policy_sha256"] != policy_pack_sha256(policy_pack):
                errors.append("policy_authorization_policy_sha256_mismatch")
            if auth["approval_record_sha256"] != policy_approval_record_sha256(approval):
                errors.append("policy_authorization_approval_sha256_mismatch")
            auth_errors = validate_policy_authorization(policy_pack, approval, trust_context, now)
            errors.extend("policy_authorization:" + error for error in auth_errors)
        else:
            errors.append("policy_pack_or_approval_missing")
    elif mode == "human_frozen":
        if "policy_authorization" in freeze:
            errors.append("human_freeze_must_not_have_policy_authorization")
        if freeze["freeze"]["approval_kind"] != "human_frozen":
            errors.append("freeze_human_fields_invalid")
    else:
        errors.append("authorization_mode_unknown")
    errors.extend(_forbidden_errors(freeze, "freeze_forbidden_content:"))
    return sorted(set(errors))


def validate_contract_freeze_v3(
    freeze: Any,
    all_bound_artifacts: Any,
    trust_context: Any = None,
    now: str | None = None,
    *,
    runtime_snapshot: Any = None,
    compiler_manifest: Any = None,
) -> list[str]:
    """Authoritative RepairContractFreezeV3 validation (rejects V2 / snapshot-less freezes)."""
    snapshot = runtime_snapshot
    manifest = compiler_manifest
    if isinstance(all_bound_artifacts, dict):
        if snapshot is None:
            snapshot = all_bound_artifacts.get("runtime_snapshot")
        if manifest is None:
            manifest = all_bound_artifacts.get("compiler_manifest")
    try:
        current = capture_runtime_snapshot()
    except RuntimeSnapshotError as exc:
        return sorted(
            set(["runtime_snapshot_current_environment_unavailable"] + exc.reason_codes)
        )
    return _freeze_v3_errors(
        freeze, all_bound_artifacts, trust_context, now, snapshot, manifest, current
    )
