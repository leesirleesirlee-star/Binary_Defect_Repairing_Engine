"""Contract tests for the versioned capability registry data (P1-1, issue #300)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema

from schemas.capability_semantics import (
    capability_profile_errors,
    derive_capability_status,
    is_supported_within_scope,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
REGISTRY = SCHEMAS / "capabilities"


def _validator(name: str):
    schema = json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _profiles() -> list[tuple[Path, dict]]:
    files = sorted(REGISTRY.glob("*.json"))
    assert files, "capability registry has no profile rows"
    return [(path, json.loads(path.read_text(encoding="utf-8"))) for path in files]


def test_registry_rows_are_schema_and_semantics_valid() -> None:
    profile_validator = _validator("CapabilityProfileV1")
    declaration_validator = _validator("CapabilityDeclarationV1")
    evidence_validator = _validator("CapabilityEvidenceV1")
    seen: set[tuple[str, int]] = set()
    for path, profile in _profiles():
        assert profile_validator.is_valid(profile), path.name
        assert declaration_validator.is_valid(profile["declaration"]), path.name
        assert evidence_validator.is_valid(profile["evidence"]), path.name
        assert capability_profile_errors(profile) == [], path.name
        key = (profile["capability_id"], profile["version"])
        assert key not in seen
        seen.add(key)
        assert path.stem == profile["capability_id"]
        assert profile["known_limitations"]


def test_registry_has_no_supported_claims_without_certified_evidence() -> None:
    rows = {profile["capability_id"]: profile for _, profile in _profiles()}
    assert rows
    for capability_id, profile in rows.items():
        assert profile["certification"]["derived_status"] != "SUPPORTED", capability_id
        assert derive_capability_status(profile) != "SUPPORTED", capability_id
        assert is_supported_within_scope(profile) is False, capability_id
        assert profile["certification"]["certification_version"] == 0
        assert profile["certification"]["certified_at"] is None
        assert profile["certification"]["valid_until"] is None
        forged = copy.deepcopy(profile)
        forged["certification"]["derived_status"] = "SUPPORTED"
        errors = capability_profile_errors(forged)
        assert "supported_requires_independent_attestation" in errors, capability_id
        assert derive_capability_status(forged) != "SUPPORTED", capability_id
        assert is_supported_within_scope(forged) is False, capability_id

    et_exec = rows["elf-x86-64-et-exec-s1"]
    assert derive_capability_status(et_exec) == "EXPERIMENTAL"
    assert et_exec["declaration"]["repair"]["backend_id"] == "s1-direct-patch"
    assert et_exec["declaration"]["binary_features"]["elf_type"] == "ET_EXEC"
    assert et_exec["declaration"]["binary_features"]["pie"] is False
    assert et_exec["declaration"]["binary_features"]["stripped"] is False
    assert et_exec["evidence"]["tests"] == []

    pie = rows["elf-x86-64-pie-stripped"]
    assert derive_capability_status(pie) == "UNSUPPORTED"
    assert pie["declaration"]["binary_features"]["elf_type"] == "ET_DYN"
    assert pie["declaration"]["binary_features"]["pie"] is True
    assert pie["declaration"]["binary_features"]["stripped"] is True
    assert pie["declaration"]["repair"]["backend_id"] is None
    assert any("not supported" in item.lower() for item in pie["known_limitations"])
