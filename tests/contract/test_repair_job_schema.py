"""Contract tests for RepairJobV1 schema and ADR-0012 (WS2a design)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "RepairJobV1.schema.json"
EXAMPLES = ROOT / "schemas" / "examples"
ADR_PATH = ROOT / "docs" / "adr" / "ADR-0012-repair-job-v1.md"
EXAMPLE_FILES = {
    "accepted": "RepairJobV1-accepted.json",
    "analysis_only": "RepairJobV1-analysis-only.json",
    "unsupported": "RepairJobV1-unsupported.json",
    "invalid": "RepairJobV1-invalid.json",
}


def _schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _validator():
    schema = _schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / EXAMPLE_FILES[name]).read_text(encoding="utf-8"))


def _errors(doc: dict) -> list[str]:
    return [e.message for e in _validator().iter_errors(doc)]


def test_schema_is_valid_draft_2020_12() -> None:
    _validator()
    schema = _schema()
    assert schema["title"] == "RepairJobV1"
    assert schema["properties"]["schema_version"]["const"] == "RepairJobV1"
    # WS2a legacy adapter reason code (additive enum value)
    assert "analysis_no_supported_finding" in schema["$defs"]["reason_code"]["enum"]


@pytest.mark.parametrize("name", sorted(EXAMPLE_FILES))
def test_examples_validate(name: str) -> None:
    doc = _example(name)
    assert _errors(doc) == []
    assert doc["admission"]["status"] == name
    assert doc["execution"]["status"] == "not_started"
    assert doc["proofs"] == {
        "behaviour": {"status": "not_run"},
        "compliance": {"status": "not_run"},
    }


def test_accepted_example_is_traceable_and_never_verified() -> None:
    doc = _example("accepted")
    assert doc["intake_mode"] == "general_upload"
    assert "fixture_id" not in doc
    assert "legacy_catalog_ref" not in doc
    assert doc["admission"]["reason_codes"] == []
    cont = doc["contract"]
    assert cont["binary_sha256"] == doc["binary"]["sha256"]
    assert cont["case_set_sha256"] == doc["cases"]["case_set_sha256"]
    prov = doc["provenance"]
    assert prov["binary_sha256"] == doc["binary"]["sha256"]
    assert prov["case_bundle_sha256"] == doc["cases"]["case_bundle_sha256"]
    assert prov["case_set_sha256"] == doc["cases"]["case_set_sha256"]
    assert prov["contract_sha256"] == cont["sha256"]
    # admission is not a verdict: no "verified" token is an admissible status
    status_values = {
        "admission": set(_schema()["properties"]["admission"]["properties"][
            "status"]["enum"]),
        "execution": set(_schema()["properties"]["execution"]["properties"][
            "status"]["enum"]),
        "proofs": set(_schema()["properties"]["proofs"]["properties"][
            "behaviour"]["properties"]["status"]["enum"]),
    }
    for values in status_values.values():
        assert "verified" not in values
        assert "passed" not in values or values is status_values["proofs"]


def test_kind_and_validation_status_are_orthogonal() -> None:
    base = _example("accepted")
    # invalid_poc + valid is a normal, parseable defect-triggering input
    doc = copy.deepcopy(base)
    rec = doc["cases"]["records"][1]
    assert rec["kind"] == "invalid_poc"
    assert rec["validation_status"] == "valid"
    assert _errors(doc) == []
    # invalid_poc + invalid is allowed (structurally broken trigger input)
    doc = copy.deepcopy(base)
    rec = doc["cases"]["records"][1]
    rec.update({
        "validation_status": "invalid",
        "reason_code": "case_invalid_format",
        "canonical_sha256": None,
    })
    assert _errors(doc) == []
    # valid_regression + invalid is allowed (broken regression case)
    doc = copy.deepcopy(base)
    rec = doc["cases"]["records"][0]
    rec.update({
        "validation_status": "invalid",
        "reason_code": "case_invalid_format",
        "canonical_sha256": None,
    })
    assert _errors(doc) == []
    # valid case cannot carry a reason code / null hashes
    doc = copy.deepcopy(base)
    doc["cases"]["records"][0]["reason_code"] = "case_invalid_format"
    assert _errors(doc) != []
    doc = copy.deepcopy(base)
    doc["cases"]["records"][0]["canonical_sha256"] = None
    assert _errors(doc) != []
    # invalid case must carry a reason code
    doc = copy.deepcopy(base)
    doc["cases"]["records"][1].update({
        "validation_status": "invalid", "reason_code": None})
    assert _errors(doc) != []
    # unknown kind / validation status rejected
    doc = copy.deepcopy(base)
    doc["cases"]["records"][1]["kind"] = "crash_evidence"
    assert _errors(doc) != []
    doc = copy.deepcopy(base)
    doc["cases"]["records"][1]["validation_status"] = "unknown"
    assert _errors(doc) != []


def test_admission_status_conditional_reason_codes() -> None:
    base = _example("accepted")
    # accepted cannot have reason codes
    doc = copy.deepcopy(base)
    doc["admission"]["reason_codes"] = ["contract_missing"]
    assert _errors(doc) != []
    # non-accepted statuses require at least one reason
    for status in ("analysis_only", "unsupported", "invalid"):
        doc = copy.deepcopy(base)
        doc["admission"] = {
            "status": status, "reason_codes": [],
            "policy_version": "RepairJobAdmissionV1"}
        assert _errors(doc) != [], status
    # unknown/verified admission or proof/execution status is rejected
    doc = copy.deepcopy(base)
    doc["admission"]["status"] = "verified"
    assert _errors(doc) != []
    doc = copy.deepcopy(base)
    doc["execution"]["status"] = "verified"
    assert _errors(doc) != []
    doc = copy.deepcopy(base)
    doc["proofs"]["behaviour"]["status"] = "verified"
    assert _errors(doc) != []
    # unknown reason code rejected
    doc = copy.deepcopy(_example("analysis_only"))
    doc["admission"]["reason_codes"] = ["made_up_reason"]
    assert _errors(doc) != []


def test_intake_mode_and_no_fake_fixture_id() -> None:
    base = _example("accepted")
    # general upload must not synthesize fixture_id or carry a catalog ref
    doc = copy.deepcopy(base)
    doc["fixture_id"] = "upload-aaaaaaaa"
    assert _errors(doc) != []
    doc = copy.deepcopy(base)
    doc["legacy_catalog_ref"] = "fixtures/null-deref-01"
    assert _errors(doc) != []
    # legacy demo mode requires legacy_catalog_ref and keeps the same schema
    doc = copy.deepcopy(base)
    doc["intake_mode"] = "legacy_fixture_demo"
    assert _errors(doc) != []
    doc["legacy_catalog_ref"] = "fixtures/null-deref-01"
    assert _errors(doc) == []
    # legacy mode still has no fixture_id field in the schema
    doc["fixture_id"] = "null-deref-01"
    assert _errors(doc) != []


def test_required_hashes_contract_binding_and_file_refs() -> None:
    base = _example("accepted")
    for path in (
        ("binary", "sha256"),
        ("cases", "case_bundle_sha256"),
        ("cases", "case_set_sha256"),
        ("provenance", "binary_sha256"),
        ("provenance", "case_bundle_sha256"),
        ("provenance", "case_set_sha256"),
        ("provenance", "request_fingerprint"),
    ):
        doc = copy.deepcopy(base)
        del doc[path[0]][path[1]]
        assert _errors(doc) != [], path
    # contract must carry both binding hashes
    for key in ("binary_sha256", "case_set_sha256"):
        doc = copy.deepcopy(base)
        del doc["contract"][key]
        assert _errors(doc) != [], key
    # hashes must be lowercase hex-64
    doc = copy.deepcopy(base)
    doc["binary"]["sha256"] = "A" * 64
    assert _errors(doc) != []
    # raw bytes are never embedded: only artifact_ref + size + sha256
    doc = copy.deepcopy(base)
    doc["binary"]["content"] = "…raw bytes…"
    assert _errors(doc) != []
    # invalid ELF example keeps provenance hashes traceable
    inv = _example("invalid")
    assert inv["admission"]["status"] == "invalid"
    assert inv["binary"]["elf"]["truncated"] is True
    assert len(inv["provenance"]["binary_sha256"]) == 64


def test_adr_records_the_owner_version_decisions() -> None:
    text = ADR_PATH.read_text(encoding="utf-8")
    for token in (
        "RepairJobV1", "schemas/RepairJobV1.schema.json",
        "accepted", "analysis_only", "unsupported", "invalid",
        "kind", "validation_status", "invalid_poc",
        "raw_sha256", "case_bundle_sha256", "case_set_sha256",
        "request_fingerprint", "idempotency", "single status authority",
        "phase", "pipeline/jobs/", "M3",
        "ET_EXEC", "ET_DYN", "stripped",
        "unregistered", "general_upload", "legacy_fixture_demo",
        "contract_binding_mismatch", "no fake", "fixture_id",
    ):
        assert token in text, token
    # the ADR is explicit that accepted is not verified and WS2a does not run repair
    assert "accepted" in text and "never means" in text
    assert "verified" in text


def test_case_raw_artifact_raw_hash_and_invalid_canonical_rules() -> None:
    base = _example("accepted")
    # every submitted case record must expose its raw artifact ref/size/sha256
    doc = copy.deepcopy(base)
    del doc["cases"]["records"][0]["raw_artifact"]
    assert _errors(doc) != []
    for key in ("artifact_ref", "size", "sha256"):
        doc = copy.deepcopy(base)
        del doc["cases"]["records"][0]["raw_artifact"][key]
        assert _errors(doc) != [], key
    # raw_sha256 is required (even for invalid records), never null
    doc = copy.deepcopy(base)
    rec = doc["cases"]["records"][1]
    rec.update({"validation_status": "invalid",
                "reason_code": "case_invalid_format",
                "canonical_sha256": None})
    assert _errors(doc) == []
    doc = copy.deepcopy(base)
    doc["cases"]["records"][1]["raw_sha256"] = None
    assert _errors(doc) != []
    # invalid record with a non-null canonical hash is rejected (P2 fix)
    doc = copy.deepcopy(base)
    rec = doc["cases"]["records"][1]
    rec.update({"validation_status": "invalid",
                "reason_code": "case_invalid_format",
                "canonical_sha256": "a" * 64})
    assert _errors(doc) != []
    # examples keep raw_sha256 == raw_artifact.sha256 for every case
    for name in ("accepted", "analysis_only", "unsupported"):
        for rec in _example(name)["cases"]["records"]:
            assert rec["raw_sha256"] == rec["raw_artifact"]["sha256"]


def test_case_stdin_content_binding_contract() -> None:
    base = _example("accepted")
    # default examples have no stdin: null ref + null hash
    for rec in base["cases"]["records"]:
        assert rec["input"]["stdin_artifact_ref"] is None
        assert rec["input"]["stdin_sha256"] is None
    # a ref requires a 64-hex content hash and vice versa
    doc = copy.deepcopy(base)
    rec = doc["cases"]["records"][0]
    rec["input"]["stdin_artifact_ref"] = "artifacts/sha256/" + "c" * 64
    assert _errors(doc) != []
    rec["input"]["stdin_sha256"] = "d" * 64
    assert _errors(doc) == []
    doc = copy.deepcopy(base)
    doc["cases"]["records"][0]["input"]["stdin_sha256"] = "d" * 64
    assert _errors(doc) != []
    doc = copy.deepcopy(base)
    doc["cases"]["records"][0]["input"]["stdin_artifact_ref"] = (
        "artifacts/sha256/" + "c" * 64)
    doc["cases"]["records"][0]["input"]["stdin_sha256"] = "D" * 64
    assert _errors(doc) != []
    # stdin_sha256 is part of the canonical set hash (see canonical vectors)
    vectors = json.loads((EXAMPLES / "RepairJobV1-canonical-vectors.json")
                         .read_text(encoding="utf-8"))
    added = vectors["case_set"]["stdin_added"]["expected_sha256"]
    changed = vectors["case_set"]["stdin_changed_same_ref"]["expected_sha256"]
    assert added != changed


def test_request_separates_repair_and_execution_backends() -> None:
    base = _example("accepted")
    assert base["request"]["repair_backend"] == "s1"
    assert base["request"]["execution_backend"] == "github-linux"
    for key in ("repair_backend", "execution_backend"):
        doc = copy.deepcopy(base)
        del doc["request"][key]
        assert _errors(doc) != [], key
    # old ambiguous single 'backend' shape is no longer accepted
    doc = copy.deepcopy(base)
    doc["request"] = {"backend": "s1"}
    assert _errors(doc) != []
    # execution backend must be an implemented backend for accepted (semantic rule)
    adr = ADR_PATH.read_text(encoding="utf-8")
    assert "github-linux" in adr
    assert "managed-sandbox" in adr and "private-sandbox" in adr
    assert "repair_backend" in adr and "execution_backend" in adr


def test_adr_records_governance_and_canonical_vector_decisions() -> None:
    text = ADR_PATH.read_text(encoding="utf-8")
    for token in (
        "approval pool", "any ONE APPROVED review",
        "M4", "M5", "M2 (@huajinyao)", "M3", "pipeline/jobs/",
        "repair_backend", "execution_backend", "github-linux",
        "managed-sandbox", "private-sandbox",
        "raw_artifact", "stdin_sha256",
        "RepairCaseCanonicalV1", "RepairCaseSetV1", "RepairCaseBundleV1",
        "RepairJobRequestV1", "RepairJobV1-canonical-vectors.json",
        "test vectors", "stdin content", "required to be null",
        "AGENTS.md", "modules.json", "CODEOWNERS",
        "ContractBindingV1", "evidence_bundle_sha256",
        "RepairEvidenceBundleV1", "e_version", "ET_REL",
        "execution_not_wired", "pipeline/jobs/elf_facts.py",
        "cross-process", "stdin_base64", "argv", "env",
    ):
        assert token in text, token
    assert "RepairJobV1-canonical-vectors.json" in text



def test_accepted_requires_contract_and_valid_case() -> None:
    base = _example("accepted")
    # accepted + null contract is structurally rejected
    doc = copy.deepcopy(base)
    doc["contract"] = None
    assert _errors(doc) != []
    # accepted + empty valid case set is structurally rejected
    doc = copy.deepcopy(base)
    doc["cases"]["valid_case_ids"] = []
    assert _errors(doc) != []
    # non-accepted statuses may have contract null / empty valid cases
    assert _errors(_example("analysis_only")) == []
    assert _errors(_example("unsupported")) == []
    assert _errors(_example("invalid")) == []


def test_backend_params_optional_normalized_and_typed() -> None:
    base = _example("accepted")
    doc = copy.deepcopy(base)
    del doc["request"]["backend_params"]
    assert _errors(doc) == []
    doc = copy.deepcopy(base)
    doc["request"]["backend_params"] = {}
    assert _errors(doc) == []
    doc = copy.deepcopy(base)
    doc["request"]["backend_params"] = None
    assert _errors(doc) != []
    doc = copy.deepcopy(base)
    doc["request"]["backend_params"] = []
    assert _errors(doc) != []
    vectors = json.loads((EXAMPLES / "RepairJobV1-canonical-vectors.json")
                         .read_text(encoding="utf-8"))
    req = vectors["request_fingerprint"]
    assert ("backend_params_omitted" in req
            and "backend_params_empty" in req)
    assert (req["backend_params_omitted"]["expected_sha256"]
            == req["backend_params_empty"]["expected_sha256"])


def test_adr_has_single_fingerprint_formula_and_code_owner_rules() -> None:
    text = ADR_PATH.read_text(encoding="utf-8")
    assert text.count("request_fingerprint = SHA-256") == 1
    assert "contract_sha256|null, backend, backend_params" not in text
    assert "approval pool" in text
    assert "any ONE APPROVED review" in text
    assert "non-code-owner" in text
    assert "not** a code owner" in text
    assert "require_code_owner_review" in text
    assert "backend_params_omitted" in text
    assert "backend_params_empty" in text
    assert "non-null object" in text and "valid_case_ids" in text
    owners = (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    lines = [line.strip() for line in owners.splitlines()
             if line.strip() and not line.strip().startswith("#")]
    assert lines
    # Governance amendment (#348): ordinary paths remain the four-person pool;
    # independent verification/guest/fixture-test paths and governance
    # control-plane paths (CODEOWNERS, workflows, approval checker and its
    # tests) are M3-primary with M1 as the designated alternate only for
    # M3-authored PRs (enforced by the CI governance check). This contract test
    # is forward-compatible with the current four-owner layout, the M3-only
    # layout, and the M3+M1 alternate layout.
    exclusive_prefixes = (
        "/pipeline/verify/",
        "/tests/verify/",
        "/guest/",
        "/tests/guest/",
        "/fixtures/",
        "/tests/fixture/",
        "/.github/CODEOWNERS",
        "/.github/workflows/",
        "/scripts/check_governance_approvals.py",
        "/tests/scripts/test_check_governance_approvals.py",
    )
    pool = ("@leesirleesirlee-star", "@chenfanaichifan",
            "@hxw64", "@lyz200807")
    exclusive_owner_sets = (
        ["@chenfanaichifan"],
        ["@chenfanaichifan", "@leesirleesirlee-star"],
        list(pool),
    )
    for line in lines:
        if line.startswith(exclusive_prefixes):
            assert line.split()[1:] in exclusive_owner_sets, line
        else:
            for handle in pool:
                assert handle in line, (handle, line)
        assert "@huajinyao" not in line, line



def test_contract_binding_v1_schema_is_formal_and_strict() -> None:
    binding_path = ROOT / "schemas" / "ContractBindingV1.schema.json"
    schema = json.loads(binding_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    good = {
        "schema_version": "ContractBindingV1",
        "binary_sha256": "a" * 64,
        "case_set_sha256": "b" * 64,
    }
    assert [e.message for e in validator.iter_errors(good)] == []
    bad_cases = [
        {"schema_version": "ContractV2", "binary_sha256": "a" * 64,
         "case_set_sha256": "b" * 64},
        {"schema_version": "ContractBindingV1", "binary_sha256": "a" * 64},
        {"schema_version": "ContractBindingV1", "binary_sha256": "a" * 64,
         "case_set_sha256": "b" * 64, "extra": 1},
        {"schema_version": "ContractBindingV1", "binary_sha256": "A" * 64,
         "case_set_sha256": "b" * 64},
    ]
    for bad in bad_cases:
        assert [e.message for e in validator.iter_errors(bad)] != [], bad
    # A two-SHA JSON is not a full ContractV2 artifact.
    v2_schema = json.loads(
        (ROOT / "schemas" / "ContractV2.schema.json").read_text(encoding="utf-8"))
    v2 = jsonschema.Draft202012Validator(v2_schema)
    fake_v2 = {"schema_version": "ContractV2", "binary_sha256": "a" * 64,
               "case_set_sha256": "b" * 64}
    assert [e.message for e in v2.iter_errors(fake_v2)] != []
    fixture_contract = json.loads(
        (ROOT / "fixtures" / "null-deref-01" / "contract.json").read_text(
            encoding="utf-8"))
    assert [e.message for e in v2.iter_errors(fixture_contract)] == []


def test_provenance_requires_evidence_bundle_hash() -> None:
    base = _example("accepted")
    assert "evidence_bundle_sha256" in base["provenance"]
    assert len(base["provenance"]["evidence_bundle_sha256"]) == 64
    doc = copy.deepcopy(base)
    del doc["provenance"]["evidence_bundle_sha256"]
    assert _errors(doc) != []
    doc = copy.deepcopy(base)
    doc["provenance"]["evidence_bundle_sha256"] = "U" * 64
    assert _errors(doc) != []
    assert base["contract"]["schema"] == "ContractBindingV1"

