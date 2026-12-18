"""Standard IDs and constants for CapabilityProfileV1 (ADR-0016, issue #300)."""

from __future__ import annotations

CAPABILITY_PROFILE_SCHEMA_VERSION = "CapabilityProfileV1"
CAPABILITY_DECLARATION_SCHEMA_VERSION = "CapabilityDeclarationV1"
CAPABILITY_EVIDENCE_SCHEMA_VERSION = "CapabilityEvidenceV1"
CERTIFICATION_RULE_VERSION = "CapabilityCertificationV1"

SUPPORT_LEVELS = (
    "SUPPORTED",
    "EXPERIMENTAL",
    "ANALYSIS_ONLY",
    "UNSUPPORTED",
    "BLOCKED",
    "STALE",
)

FORMAT_IDS = ("elf", "pe", "macho", "wasm")
ARCHITECTURE_IDS = ("x86-64", "aarch64")
BITNESS_VALUES = (32, 64)
ENDIANNESS_IDS = ("little", "big")
OS_IDS = ("linux", "darwin", "windows")
ABI_IDS = ("sysv-amd64", "aarch64-linux", "ms-x64", "darwin-arm64")
ELF_TYPE_IDS = ("ET_EXEC", "ET_DYN", "ET_REL")
RELOCATION_IDS = ("none", "static", "dynamic", "pie")
LINKAGE_IDS = ("static", "dynamic")
SITE_KIND_IDS = (
    "memory_access",
    "load_site",
    "store_site",
    "call_site",
    "branch_site",
    "format_site",
)
DEFECT_MECHANISM_IDS = (
    "stack_buffer_overflow",
    "heap_buffer_overflow",
    "use_after_free",
    "format_string",
    "integer_overflow",
    "null_deref",
)
STRATEGY_ATOM_IDS = ("write_stream", "skip_site", "branch_error_block", "exit")
REPAIR_BACKEND_IDS = ("s1-direct-patch", "binary-rewriter", "scribe-style")
ANALYSIS_TOOL_IDS = ("objdump", "ghidra", "capstone", "angr", "radare2")
PROOF_TYPE_IDS = ("independent_compliance", "behaviour", "backend_specific")
REQUIRED_PROOF_TYPES = ("independent_compliance", "behaviour")
ORACLE_PROFILE_IDS = (
    "OracleExitV1",
    "OracleOutputV1",
    "OracleIOV1",
    "OracleSideEffectV1",
    "OracleDifferentialV1",
)
GUEST_PROFILE_IDS = (
    "lima-vz-aarch64-qemu-x86-64-config-record",
    "local-host-test",
)
TEST_KIND_IDS = ("positive", "negative", "attack")
TEST_STATUS_IDS = ("passed", "failed", "not_run")
EVIDENCE_REF_KINDS = (
    "run_record",
    "report",
    "artifact",
    "attestation",
    "compliance_proof",
    "behaviour_proof",
)
CERTIFICATION_TRIGGER_IDS = (
    "repair_backend_changed",
    "verifier_changed",
    "oracle_profile_changed",
    "guest_image_changed",
    "parser_toolchain_changed",
    "execution_environment_changed",
    "analysis_toolchain_changed",
    "dependency_version_changed",
    "certification_expired",
    "revocation",
)
DEPENDENCY_KEYS = (
    "repair_backend",
    "verifier",
    "oracle_profile",
    "guest_image",
    "parser_toolchain",
    "execution_environment",
    "analysis_toolchain",
)
