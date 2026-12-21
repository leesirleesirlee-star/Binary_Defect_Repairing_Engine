"""Contract tests for WS2b-0: RepairContractV1, S1InputContextV1, S1ExecutionResultV1."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

from schemas.ws2b0_semantics import (
    context_sha as semantic_context_sha,
)
from schemas.ws2b0_semantics import (
    validate_execution_result_semantics,
    validate_input_context_semantics,
    validate_repair_contract_semantics,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = {
    "contract": ROOT / "schemas" / "RepairContractV1.schema.json",
    "context": ROOT / "schemas" / "S1InputContextV1.schema.json",
    "result": ROOT / "schemas" / "S1ExecutionResultV1.schema.json",
    "binding": ROOT / "schemas" / "ContractBindingV1.schema.json",
    "legacy_v2": ROOT / "schemas" / "ContractV2.schema.json",
}
EXAMPLES = {
    "contract": ROOT / "schemas" / "examples" / "RepairContractV1-example.json",
    "context": ROOT / "schemas" / "examples" / "S1InputContextV1-example.json",
    "result_verified": ROOT / "schemas" / "examples" / "S1ExecutionResultV1-verified.json",
    "result_unverified": ROOT / "schemas" / "examples" / "S1ExecutionResultV1-unverified.json",
    "result_not_run": ROOT / "schemas" / "examples" / "S1ExecutionResultV1-not-run.json",
    "result_strategy_failed": (
        ROOT / "schemas" / "examples" / "S1ExecutionResultV1-strategy-failed.json"
    ),
}
ADR_PATH = ROOT / "docs" / "adr" / "ADR-0013-repair-contract-v1-and-s1-job-context.md"
EXPECTED_CONTEXT_SHA = "e6be0d21e1d31b3cbdebcfcd44aea6da21d84568e191e6ed8496ee23f7af66e6"


def _schema(name: str) -> dict:
    return json.loads(SCHEMAS[name].read_text(encoding="utf-8"))


def _validator(name: str):
    schema = _schema(name)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _example(name: str) -> dict:
    return json.loads(EXAMPLES[name].read_text(encoding="utf-8"))


def _errors(name: str, doc: dict) -> list[str]:
    return [e.message for e in _validator(name).iter_errors(doc)]


def _context_sha(context: dict) -> str:
    canonical = json.dumps(context, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(("S1InputContextV1\n" + canonical).encode("utf-8")).hexdigest()


def test_schemas_are_valid_draft_2020_12() -> None:
    for name in ("contract", "context", "result"):
        _validator(name)
    assert _schema("contract")["title"] == "RepairContractV1"
    assert _schema("context")["title"] == "S1InputContextV1"
    assert _schema("result")["title"] == "S1ExecutionResultV1"


@pytest.mark.parametrize("name", sorted(EXAMPLES))
def test_examples_validate(name: str) -> None:
    kind = {"contract": "contract", "context": "context"}.get(name, "result")
    assert _errors(kind, _example(name)) == [], name


def test_context_hash_vector_and_result_bindings() -> None:
    context = _example("context")
    assert _context_sha(context) == EXPECTED_CONTEXT_SHA
    assert semantic_context_sha(context) == EXPECTED_CONTEXT_SHA
    assert validate_input_context_semantics(context) == []
    for name in (
        "result_verified",
        "result_unverified",
        "result_not_run",
        "result_strategy_failed",
    ):
        result = _example(name)
        assert result["input_context_sha256"] == EXPECTED_CONTEXT_SHA
        assert validate_execution_result_semantics(result, context) == []
        assert result["job_id"] == context["job_id"]
        assert result["bindings"]["binary_sha256"] == context["binary"]["sha256"]
        assert result["bindings"]["case_set_sha256"] == context["cases"]["case_set_sha256"]
        assert result["bindings"]["contract_sha256"] == context["contract"]["sha256"]
        assert result["bindings"]["strategy_sha256"] == context["strategy"]["sha256"]


def test_repair_contract_required_fields_and_bindings() -> None:
    base = _example("contract")
    for field in (
        "schema_version",
        "contract_id",
        "defect_class",
        "binary_sha256",
        "case_set_sha256",
        "allowed_edits",
        "repair_policy",
        "stated_criteria",
        "site_binding",
        "criteria_source",
    ):
        doc = copy.deepcopy(base)
        del doc[field]
        assert _errors("contract", doc) != [], field
    # binding hashes are strict lowercase hex; old fixture binary changing
    # invalidates the contract through the binding (checked by WS2b-3 runtime).
    doc = copy.deepcopy(base)
    doc["binary_sha256"] = "A" * 64
    assert _errors("contract", doc) != []
    doc = copy.deepcopy(base)
    doc["case_set_sha256"] = "not-a-sha"
    assert _errors("contract", doc) != []
    # all four security constraints are fixed true; a contract cannot relax them
    for key in ("forbid_wx", "forbid_new_segments", "forbid_new_imports", "forbid_text_relocation"):
        doc = copy.deepcopy(base)
        doc["repair_policy"]["segment_permissions"][key] = False
        assert _errors("contract", doc) != [], key
    # extra fields are rejected (no fixture_dir / fixture_id smuggling)
    doc = copy.deepcopy(base)
    doc["fixture_id"] = "stack-overflow-01"
    assert _errors("contract", doc) != []
    doc = copy.deepcopy(base)
    doc["site_binding"]["fixture_manifest_path"] = "fixtures/x"
    assert _errors("contract", doc) != []
    # allowed edit names and criteria source are bounded
    doc = copy.deepcopy(base)
    doc["allowed_edits"]["edit_names"] = ["arbitrary_write"]
    assert _errors("contract", doc) != []
    doc = copy.deepcopy(base)
    doc["criteria_source"]["kind"] = "model_guess"
    assert _errors("contract", doc) != []
    doc = copy.deepcopy(base)
    doc["site_binding"]["instruction_hex"] = "E8F0"  # uppercase/not lowercase
    assert _errors("contract", doc) != []
    doc = copy.deepcopy(base)
    doc["allowed_edits"]["min_edits"] = 3
    doc["allowed_edits"]["max_edits"] = 2
    assert _errors("contract", doc) == []  # cross-field rule is semantic
    assert any("min_edits" in e for e in validate_repair_contract_semantics(doc))
    assert validate_repair_contract_semantics(base) == []


def test_contract_binding_is_not_a_repair_contract_and_legacy_is_separate() -> None:
    binding = json.loads(
        (ROOT / "schemas" / "examples" / "RepairJobV1-accepted.json").read_text(encoding="utf-8")
    )["contract"]
    binding_doc = {
        "schema_version": "ContractBindingV1",
        "binary_sha256": "a" * 64,
        "case_set_sha256": "b" * 64,
    }
    assert _errors("binding", binding_doc) == []
    assert binding["schema"] == "ContractBindingV1"
    # ContractBindingV1 is not a RepairContractV1
    assert _errors("contract", binding_doc) != []
    # RepairContractV1 is not a ContractBindingV1 (extra fields)
    assert _errors("binding", _example("contract")) != []
    # legacy ContractV2 fixture is not a RepairContractV1 either
    legacy = json.loads(
        (ROOT / "fixtures" / "null-deref-01" / "contract.json").read_text(encoding="utf-8")
    )
    assert _errors("legacy_v2", legacy) == []
    assert _errors("contract", legacy) != []


def test_input_context_is_fixture_free_and_hash_bound() -> None:
    base = _example("context")
    # example semantic invariants (schema cannot express cross-field equality)
    assert base["intake_mode"] == "general_upload"
    assert "legacy_catalog_ref" not in base
    assert "fixture_id" not in base and "case_dir" not in base
    assert base["contract"]["binary_sha256"] == base["binary"]["sha256"]
    assert base["contract"]["case_set_sha256"] == base["cases"]["case_set_sha256"]
    assert base["provenance"]["binary_sha256"] == base["binary"]["sha256"]
    assert base["provenance"]["case_set_sha256"] == base["cases"]["case_set_sha256"]
    assert base["provenance"]["contract_sha256"] == base["contract"]["sha256"]
    assert base["provenance"]["strategy_sha256"] == base["strategy"]["sha256"]
    assert base["contract"]["schema"] == "RepairContractV1"
    assert base["strategy"]["schema"] == "StrategyArtifactV1"
    for field in ("binary", "cases", "contract", "strategy", "execution", "provenance"):
        doc = copy.deepcopy(base)
        del doc[field]
        assert _errors("context", doc) != [], field
    # fixture directory keys are not accepted anywhere
    doc = copy.deepcopy(base)
    doc["case_dir"] = "fixtures/stack-overflow-01"
    assert _errors("context", doc) != []
    # only valid case records may enter the execution set
    doc = copy.deepcopy(base)
    doc["cases"]["records"][0]["validation_status"] = "invalid"
    assert _errors("context", doc) != []
    # strategy may be null before execution (no frozen strategy yet)
    doc = copy.deepcopy(base)
    doc["strategy"] = None
    doc["provenance"]["strategy_sha256"] = None
    assert _errors("context", doc) == []
    # legacy adapter must be labelled with legacy_catalog_ref; general forbids it
    doc = copy.deepcopy(base)
    doc["intake_mode"] = "legacy_fixture_demo"
    assert _errors("context", doc) != []
    doc["legacy_catalog_ref"] = "stack-overflow-01"
    assert _errors("context", doc) == []
    doc = copy.deepcopy(base)
    doc["legacy_catalog_ref"] = "stack-overflow-01"
    assert _errors("context", doc) != []
    # only the implemented backend/guest isolation are valid
    doc = copy.deepcopy(base)
    doc["execution"]["backend"] = "managed-sandbox"
    assert _errors("context", doc) != []
    doc = copy.deepcopy(base)
    doc["execution"]["isolation"] = "host_process"
    assert _errors("context", doc) != []


def test_input_context_semantic_binding_rules() -> None:
    base = _example("context")
    assert validate_input_context_semantics(base) == []

    def setter(*path: str, value: str):
        def apply(doc: dict) -> None:
            target = doc
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value

        return apply

    mutations = {
        "contract binary != binary": setter("contract", "binary_sha256", value="1" * 64),
        "contract case-set != cases": setter("contract", "case_set_sha256", value="2" * 64),
        "provenance binary": setter("provenance", "binary_sha256", value="3" * 64),
        "provenance case-set": setter("provenance", "case_set_sha256", value="4" * 64),
        "provenance contract": setter("provenance", "contract_sha256", value="5" * 64),
        "provenance strategy": setter("provenance", "strategy_sha256", value="6" * 64),
        "binary ref not content-addressed": setter(
            "binary", "artifact_ref", value="fixtures/x/vuln.elf"
        ),
        "contract ref not content-addressed": setter(
            "contract", "artifact_ref", value="uploads/contract.json"
        ),
        "strategy ref mismatch": setter(
            "strategy", "artifact_ref", value="var/artifacts/sha256/" + "9" * 64
        ),
        "case raw ref mismatch": lambda d: d["cases"]["records"][0]["raw_artifact"].update(
            {"artifact_ref": "uploads/x.json"}
        ),
        "case canonical hash": lambda d: d["cases"]["records"][0].update(
            {"canonical_sha256": "7" * 64}
        ),
        "case_set hash": setter("cases", "case_set_sha256", value="8" * 64),
        "valid_case_ids": setter("cases", "valid_case_ids", value=["case-001"]),
    }
    for label, mutate in mutations.items():
        doc = copy.deepcopy(base)
        mutate(doc)
        assert validate_input_context_semantics(doc), label
    # sizes are declared for actual-file verification in WS2b-3
    assert base["contract"]["size"] == len(
        (ROOT / "schemas" / "examples" / "RepairContractV1-example.json").read_bytes()
    )
    assert isinstance(base["strategy"]["size"], int) and base["strategy"]["size"] >= 1
    for path in (("contract", "size"), ("strategy", "size")):
        doc = copy.deepcopy(base)
        del doc[path[0]][path[1]]
        assert _errors("context", doc) != [], path
    doc = copy.deepcopy(base)
    del doc["cases"]["records"][0]["input"]["stdin_size"]
    assert _errors("context", doc) != []
    doc = copy.deepcopy(base)
    doc["cases"]["records"][0]["input"].update(
        {
            "stdin_artifact_ref": "var/artifacts/sha256/" + "c" * 64,
            "stdin_sha256": "c" * 64,
            "stdin_size": None,
        }
    )
    assert _errors("context", doc) != []
    doc["cases"]["records"][0]["input"]["stdin_size"] = 3
    assert _errors("context", doc) == []
    # adding stdin changes canonical/case-set hashes; a stale hash is flagged
    assert validate_input_context_semantics(doc) != []
    doc = copy.deepcopy(base)
    doc["cases"]["records"][0]["input"].update(
        {
            "stdin_artifact_ref": "var/artifacts/sha256/" + "c" * 64,
            "stdin_sha256": "c" * 64,
            "stdin_size": 5,
        }
    )
    assert _errors("context", doc) == []
    assert validate_input_context_semantics(doc) != []
    doc = copy.deepcopy(base)
    doc["strategy"] = None
    doc["provenance"]["strategy_sha256"] = None
    assert validate_input_context_semantics(doc) == []
    doc["provenance"]["strategy_sha256"] = "5" * 64
    assert any("strategy" in e for e in validate_input_context_semantics(doc))


def test_execution_result_missing_proofs_never_verified() -> None:
    verified = _example("result_verified")
    unverified = _example("result_unverified")
    not_run = _example("result_not_run")
    # verified requires completed execution + both passed proofs + all hashes
    for mutation in (
        lambda d: d["proofs"]["compliance"].update({"status": "not_run"}),
        lambda d: d["proofs"]["compliance"].update({"status": "unsupported"}),
        lambda d: d["proofs"]["compliance"].update({"status": "failed"}),
        lambda d: d["proofs"]["behaviour"].update({"status": "not_run"}),
        lambda d: d["proofs"]["behaviour"].update({"status": "failed"}),
        lambda d: d["execution"].update({"status": "failed"}),
        lambda d: d["bindings"].update({"candidate_sha256": None}),
        lambda d: d["bindings"].update({"compliance_record_sha256": None}),
        lambda d: d["bindings"].update({"behaviour_proof_sha256": None}),
        lambda d: d.update({"claim_status": "accepted"}),
        lambda d: d.update({"claim_status": "verified_against_stated_criteria"}),
    ):
        doc = copy.deepcopy(verified)
        mutation(doc)
        assert _errors("result", doc) != [], doc
    # unverified example: candidate generated but both proofs missing
    assert unverified["claim_status"] == "unverified"
    assert unverified["bindings"]["candidate_sha256"] is not None
    assert unverified["proofs"]["compliance"]["status"] == "not_run"
    # a candidate with behaviour passed but compliance unsupported stays unverified
    doc = copy.deepcopy(unverified)
    doc["proofs"]["behaviour"] = {"status": "passed"}
    doc["bindings"]["behaviour_proof_sha256"] = "d" * 64
    doc["proofs"]["compliance"] = {"status": "unsupported", "checker": "contract_compliance@ws2b-2"}
    doc["verdict_reason_codes"] = ["candidate_generated", "compliance_unsupported"]
    assert _errors("result", doc) == []
    assert validate_execution_result_semantics(doc, _example("context")) == []
    # unverified cannot hide two passed proofs with completed execution
    doc = copy.deepcopy(verified)
    doc["claim_status"] = "unverified"
    doc["verdict_reason_codes"] = ["candidate_generated"]
    assert _errors("result", doc) != []
    # not_run cannot carry a candidate/proof hash
    doc = copy.deepcopy(not_run)
    doc["bindings"]["candidate_sha256"] = "8" * 64
    assert _errors("result", doc) != []
    doc = copy.deepcopy(not_run)
    doc["proofs"]["behaviour"] = {"status": "passed"}
    assert _errors("result", doc) != []
    # not_started can never be unverified or verified (P2-2)
    for status in ("unverified", "verified"):
        doc = copy.deepcopy(not_run)
        doc["claim_status"] = status
        assert _errors("result", doc) != [], status
    # failed execution cannot stay not_run
    doc = copy.deepcopy(not_run)
    doc["execution"]["status"] = "failed"
    assert _errors("result", doc) != []
    # proof objects must not duplicate hash fields (bindings are the sole authority)
    for field, target in (("proof_sha256", "behaviour"), ("record_sha256", "compliance")):
        doc = copy.deepcopy(verified)
        doc["proofs"][target][field] = "e" * 64
        assert _errors("result", doc) != [], field
    # unknown reason codes are rejected
    doc = copy.deepcopy(unverified)
    doc["verdict_reason_codes"] = ["made_up"]
    assert _errors("result", doc) != []
    # semantic cross-binding: context hash / bindings / claim reasons must agree
    context = _example("context")
    assert validate_execution_result_semantics(verified, context) == []
    doc = copy.deepcopy(verified)
    doc["input_context_sha256"] = "0" * 64
    assert validate_execution_result_semantics(doc, context) != []
    doc = copy.deepcopy(verified)
    doc["bindings"]["binary_sha256"] = "1" * 64
    assert validate_execution_result_semantics(doc, context) != []
    doc = copy.deepcopy(verified)
    doc["bindings"]["contract_sha256"] = "2" * 64
    assert validate_execution_result_semantics(doc, context) != []
    doc = copy.deepcopy(verified)
    doc["bindings"]["strategy_sha256"] = "3" * 64
    assert validate_execution_result_semantics(doc, context) != []
    doc = copy.deepcopy(unverified)
    doc["verdict_reason_codes"] = ["candidate_generated", "both_proofs_passed"]
    assert validate_execution_result_semantics(doc, context) != []
    # a passed single proof must always carry its binding hash (even unverified)
    doc = copy.deepcopy(unverified)
    doc["proofs"]["behaviour"] = {"status": "passed"}
    doc["bindings"]["behaviour_proof_sha256"] = None
    doc["proofs"]["compliance"] = {"status": "unsupported", "checker": "contract_compliance@ws2b-2"}
    doc["verdict_reason_codes"] = ["candidate_generated", "compliance_unsupported"]
    assert _errors("result", doc) != []
    assert validate_execution_result_semantics(doc, context) != []
    doc["bindings"]["behaviour_proof_sha256"] = "d" * 64
    assert _errors("result", doc) == []
    assert validate_execution_result_semantics(doc, context) == []
    doc = copy.deepcopy(unverified)
    doc["proofs"]["compliance"] = {"status": "passed", "checker": "contract_compliance@ws2b-2"}
    doc["bindings"]["compliance_record_sha256"] = None
    doc["verdict_reason_codes"] = ["candidate_generated", "behaviour_missing"]
    assert _errors("result", doc) != []
    assert validate_execution_result_semantics(doc, context) != []
    doc["bindings"]["compliance_record_sha256"] = "c" * 64
    assert _errors("result", doc) == []
    assert validate_execution_result_semantics(doc, context) == []
    # input integrity failure is an explicit unverified reason
    doc = copy.deepcopy(unverified)
    doc["bindings"].update({"candidate_sha256": None, "edit_manifest_sha256": None})
    doc["execution"]["status"] = "failed"
    doc["proofs"] = {
        "behaviour": {"status": "not_run"},
        "compliance": {"status": "not_run", "checker": "contract_compliance@ws2b-2"},
    }
    doc["verdict_reason_codes"] = ["input_integrity_failed"]
    assert _errors("result", doc) == []
    assert validate_execution_result_semantics(doc, context) == []


def test_adr_freezes_ws2b_interfaces_and_slices() -> None:
    text = ADR_PATH.read_text(encoding="utf-8")
    for token in (
        "RepairContractV1",
        "ContractBindingV1",
        "S1InputContextV1",
        "S1ExecutionResultV1",
        "StrategyArtifactV1",
        "allowed_edits",
        "repair_policy",
        "stated_criteria",
        "site_binding",
        "criteria_source",
        "case_dir",
        "fixtures/<id>",
        "no registry",
        "legacy_fixture_demo",
        "pipeline/repair/s1_engine.py",
        "pipeline/verify/contract_compliance.py",
        "pipeline/jobs/s1_service.py",
        "pipeline/ai",
        "pipeline/audit",
        "WS2b-0",
        "WS2b-1",
        "WS2b-2",
        "WS2b-3",
        "WS2b-4",
        "WS2c",
        "module:contract",
        "approval pool",
        "any ONE APPROVED review",
        "unsupported",
        "not_run",
        "unverified",
        "verified",
        "both_proofs_passed",
        "Legacy replay",
        "semantic",
        "const true",
        "single hash authority",
        "ws2b0_semantics.py",
        "input_integrity_failed",
        "containment",
        "contract_id",
        "defect_class",
        "file size",
        "re-read",
        "strategy_failed",
        "strategy_unsupported",
        "candidate_generation_failed",
        "engine-failure shape",
    ):
        assert token in text, token
    assert "e6be0d21e1d31b3cbdebcfcd44aea6da21d84568e191e6ed8496ee23f7af66e6" in text
    # WS2b-0 explicitly does not move engine/compliance code
    assert "does not\nmove engine/compliance code" in text


def test_input_integrity_failed_shape_is_closed() -> None:
    context = _example("context")
    doc = copy.deepcopy(_example("result_unverified"))
    doc["bindings"].update(
        {
            "candidate_sha256": None,
            "edit_manifest_sha256": None,
            "compliance_record_sha256": None,
            "behaviour_proof_sha256": None,
        }
    )
    doc["execution"]["status"] = "failed"
    doc["proofs"] = {
        "behaviour": {"status": "not_run"},
        "compliance": {"status": "not_run", "checker": "contract_compliance@ws2b-2"},
    }
    doc["verdict_reason_codes"] = ["input_integrity_failed"]
    assert _errors("result", doc) == []
    assert validate_execution_result_semantics(doc, context) == []

    def all_bad(mutate) -> None:
        candidate = copy.deepcopy(doc)
        mutate(candidate)
        assert _errors("result", candidate) != [], "schema must reject"
        assert validate_execution_result_semantics(candidate, context) != [], (
            "semantic validator must reject"
        )

    all_bad(lambda d: d["execution"].update({"status": "completed"}))
    all_bad(lambda d: d["execution"].update({"status": "cancelled"}))
    all_bad(lambda d: d.update({"claim_status": "verified"}))
    all_bad(lambda d: d.update({"claim_status": "not_run"}))
    for key in (
        "candidate_sha256",
        "edit_manifest_sha256",
        "compliance_record_sha256",
        "behaviour_proof_sha256",
    ):
        all_bad(lambda d, _key=key: d["bindings"].update({_key: "a" * 64}))
    all_bad(lambda d: d["proofs"]["behaviour"].update({"status": "passed"}))
    all_bad(lambda d: d["proofs"]["behaviour"].update({"status": "failed"}))
    all_bad(lambda d: d["proofs"]["compliance"].update({"status": "passed"}))
    all_bad(lambda d: d["proofs"]["compliance"].update({"status": "unsupported"}))
    all_bad(lambda d: d["proofs"]["compliance"].update({"status": "failed"}))
    all_bad(lambda d: d["verdict_reason_codes"].append("both_proofs_passed"))
    for extra in (
        "candidate_generated",
        "behaviour_missing",
        "behaviour_failed",
        "compliance_missing",
        "compliance_unsupported",
        "compliance_failed",
        "not_executed",
        "strategy_failed",
        "strategy_unsupported",
        "candidate_generation_failed",
    ):
        all_bad(lambda d, _extra=extra: d["verdict_reason_codes"].append(_extra))
    # strategy hash is an input identity and may remain present for the record
    assert doc["bindings"]["strategy_sha256"] is not None


def test_engine_failure_reasons_closed_shape() -> None:
    context = _example("context")
    base = _example("result_strategy_failed")
    assert base["claim_status"] == "unverified"
    assert base["execution"]["status"] == "failed"
    assert base["bindings"]["strategy_sha256"] is not None
    assert base["bindings"]["candidate_sha256"] is None
    assert base["bindings"]["edit_manifest_sha256"] is None
    assert base["bindings"]["compliance_record_sha256"] is None
    assert base["bindings"]["behaviour_proof_sha256"] is None
    assert base["proofs"]["behaviour"]["status"] == "not_run"
    assert base["proofs"]["compliance"]["status"] == "not_run"
    assert _errors("result", base) == []
    assert validate_execution_result_semantics(base, context) == []
    for reason in ("strategy_failed", "strategy_unsupported", "candidate_generation_failed"):
        doc = copy.deepcopy(base)
        doc["verdict_reason_codes"] = [reason]
        assert _errors("result", doc) == [], reason
        assert validate_execution_result_semantics(doc, context) == [], reason

    def all_bad(mutate) -> None:
        doc = copy.deepcopy(base)
        mutate(doc)
        assert _errors("result", doc) != [], "schema must reject"
        assert validate_execution_result_semantics(doc, context) != [], (
            "semantic validator must reject"
        )

    all_bad(lambda d: d["execution"].update({"status": "completed"}))
    all_bad(lambda d: d.update({"claim_status": "verified"}))
    all_bad(lambda d: d.update({"claim_status": "not_run"}))
    for key in (
        "candidate_sha256",
        "edit_manifest_sha256",
        "compliance_record_sha256",
        "behaviour_proof_sha256",
    ):
        all_bad(lambda d, _key=key: d["bindings"].update({_key: "a" * 64}))
    all_bad(lambda d: d["bindings"].update({"strategy_sha256": None}))
    all_bad(lambda d: d["proofs"]["behaviour"].update({"status": "passed"}))
    all_bad(lambda d: d["proofs"]["compliance"].update({"status": "unsupported"}))
    all_bad(lambda d: d["proofs"]["compliance"].update({"status": "passed"}))
    all_bad(lambda d: d["verdict_reason_codes"].append("both_proofs_passed"))
    all_bad(lambda d: d["verdict_reason_codes"].append("candidate_generated"))
    all_bad(lambda d: d["verdict_reason_codes"].append("input_integrity_failed"))
    for extra in (
        "behaviour_missing",
        "behaviour_failed",
        "compliance_missing",
        "compliance_unsupported",
        "compliance_failed",
        "not_executed",
        "strategy_failed",
        "strategy_unsupported",
        "candidate_generation_failed",
    ):
        all_bad(lambda d, _extra=extra: d["verdict_reason_codes"].append(_extra))
    # input_integrity_failed closed shape cannot carry engine failure reasons
    doc = copy.deepcopy(_example("result_unverified"))
    doc["verdict_reason_codes"] = ["input_integrity_failed", "strategy_failed"]
    assert _errors("result", doc) != []
    assert validate_execution_result_semantics(doc, context) != []
