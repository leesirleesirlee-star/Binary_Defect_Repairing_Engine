"""Tests for generic Strategy Authoring (issue #278, module: ai)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

from pipeline.ai import strategy_authoring as A
from tests.ai import _strategy_authoring_fixtures as F

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads(
    (ROOT / "schemas" / "StrategyArtifactV1.schema.json").read_text(encoding="utf-8")
)


def _authored(tmp_path: Path, **kwargs):
    root = tmp_path / "cas"
    root.mkdir(exist_ok=True)
    request, job, contract = F.build_authoring_request(root, **kwargs)
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    return result, request, job, contract, root, calls


def test_canonical_hash_helpers_match_normative_vectors() -> None:
    vectors = json.loads(
        (ROOT / "schemas" / "examples" / "RepairJobV1-canonical-vectors.json").read_text(
            encoding="utf-8"
        )
    )
    for case_vector in vectors["case_canonical"]:
        assert A.case_canonical_sha(case_vector["case"]) == case_vector["canonical_sha256"]
    for name, vector in vectors["case_set"].items():
        assert A.case_set_sha(vector["cases"]) == vector["expected_sha256"], name
    assert (
        A.case_bundle_sha(vectors["case_bundle"]["records"])
        == vectors["case_bundle"]["expected_sha256"]
    )
    assert (
        A.evidence_bundle_sha(vectors["evidence_bundle"]["records"])
        == vectors["evidence_bundle"]["expected_sha256"]
    )
    assert A.evidence_bundle_sha([]) == vectors["evidence_bundle"]["empty_expected_sha256"]
    for name, vector in vectors["request_fingerprint"].items():
        request = vector["request"]
        job = {
            "binary": {"sha256": request["binary_sha256"]},
            "cases": {"case_bundle_sha256": request["case_bundle_sha256"]},
            "provenance": {
                "evidence_bundle_sha256": request["evidence_bundle_sha256"],
                "contract_sha256": request["contract_sha256"],
                "admission_policy_version": request["admission_policy_version"],
            },
            "request": {
                "repair_backend": request["repair_backend"],
                "execution_backend": request["execution_backend"],
                "backend_params": request.get("backend_params", {}),
            },
        }
        assert A.job_request_fingerprint(job) == vector["expected_sha256"], name


def test_unregistered_in_envelope_elf_gets_schema_valid_strategy(tmp_path: Path) -> None:
    result, request, job, contract, root, calls = _authored(tmp_path)
    assert result["status"] == "authored", result["errors"]
    assert result["reason_codes"] == []
    assert len(calls) == 1
    artifact = result["artifact"]
    jsonschema.validate(artifact, SCHEMA)
    assert artifact["guard"]["site"] == "defect_site"
    assert artifact["guard"]["predicate_ir"] == {
        "op": "ne",
        "lhs": {"kind": "operand", "name": "source_ptr"},
        "rhs": {"kind": "constant", "value": 0},
    }
    assert artifact["reject_plan"][-1] == {"action": "exit", "code": 0}
    assert artifact["preconditions"]["defect_class"] == F.DEFECT_CLASS
    assert (
        artifact["provenance"]["prompt_sha256"] == result["provenance"]["prompt"]["prompt_sha256"]
    )
    assert artifact["provenance"]["response_sha256"] == result["provenance"]["response_sha256"]
    descriptor = result["strategy_artifact"]
    assert A.validate_strategy_descriptor(descriptor) == []
    blob = (root / descriptor["artifact_ref"]).read_bytes()
    assert hashlib.sha256(blob).hexdigest() == descriptor["sha256"]
    assert len(blob) == descriptor["size"]
    assert json.loads(blob) == artifact
    assert blob == A.canonical_artifact_bytes(artifact)

    assert result["validation"]["valid"] is True
    assert result["validation"]["schema_valid"] is True
    assert result["validation"]["semantic_valid"] is True
    assert result["review"]["approved"] is False
    assert result["review"]["required"] is True
    binding = result["review"]["binding"]
    expected_digest = A.approval_digest(
        job["job_id"], job["provenance"]["request_fingerprint"], descriptor
    )
    assert binding["binding_digest"] == expected_digest
    assert binding["job_id"] == job["job_id"]
    assert binding["job_request_fingerprint"] == job["provenance"]["request_fingerprint"]
    assert binding["strategy_artifact"] == descriptor

    provenance = result["provenance"]
    assert provenance["provider"]["name"] == "test-double"
    assert provenance["provider"]["requested_model"] == "synthetic-model-v1"
    assert provenance["provider"]["actual_model"] == "provider-reported-model-v1"
    assert provenance["provider"]["provider_response_model"] == "provider-reported-model-v1"
    assert provenance["provider"]["model_declared_by_model"] == "model-self-claim"
    assert provenance["provider"]["transport"] == "injected"
    assert provenance["provider_called"] is True
    assert len(provenance["attempts"]) == 1
    assert provenance["attempts"][0]["status"] == "accepted"
    assert provenance["attempts"][0]["attempt"] == 1
    assert provenance["tool_versions"]["authoring_interface"] == A.INTERFACE_VERSION
    assert "python" in provenance["tool_versions"]
    assert provenance["tool_versions"]["schemas"]["StrategyArtifactV1"]
    assert provenance["budget"]["limits"] == request["budgets"]
    assert provenance["budget"]["usage"]["attempts"] == 1
    assert provenance["budget"]["usage"]["prompt_tokens_reported"] == 100
    assert provenance["tool_calls"] == []
    assert "fixture" not in json.dumps(result).lower()
    assert "candidate" not in artifact
    assert "proof" not in artifact

    # Inputs are explicitly hash-bound in the result.
    bindings = result["input_bindings"]
    assert bindings["job_id"] == job["job_id"]
    assert bindings["job_request_fingerprint"] == job["provenance"]["request_fingerprint"]
    assert bindings["binary_sha256"] == job["binary"]["sha256"]
    assert bindings["contract_sha256"] == job["contract"]["sha256"]
    assert bindings["case_set_sha256"] == job["cases"]["case_set_sha256"]
    assert bindings["analysis_facts_sha256"] == F.analysis_facts_digest(request["analysis_facts"])
    assert result["request_fingerprint"] == A.authoring_request_fingerprint(request)
    assert result["provenance"]["request_fingerprint"] == result["request_fingerprint"]

    # Prompt hashes bind the exact assembled prompt that produced the response.
    call = calls[0]
    prompt_material = call.system + "\n\n" + call.user
    assert provenance["prompt"]["system_prompt_sha256"] == A.sha256_text(call.system)
    assert provenance["prompt"]["user_prompt_sha256"] == A.sha256_text(call.user)
    assert provenance["prompt"]["prompt_sha256"] == A.sha256_text(prompt_material)
    response_sha = hashlib.sha256(
        json.dumps(F.artifact_from_prompt(call)).encode("utf-8")
    ).hexdigest()
    assert result["provenance"]["response_sha256"] == response_sha
    assert (
        A.validate_strategy_artifact(artifact, contract=contract, capability=request["capability"])[
            "valid"
        ]
        is True
    )


def test_preflight_does_not_call_a_provider_or_need_a_key(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    preflight = A.preflight_request(request, root=root)
    assert preflight["status"] == "ready"
    assert preflight["reason_codes"] == []
    assert preflight["prompt"]["prompt_sha256"]
    assert preflight["prompt"]["estimated_prompt_tokens"] > 0
    assert preflight["input_bindings"]["analysis_facts_sha256"]
    assert preflight["provider"] == F.default_provider()
    assert preflight["budgets"] == F.default_budgets()


def test_prompt_is_contract_bound_without_hardcoded_fixture_special_cases(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "authored"
    full_prompt = calls[0].system + "\n\n" + calls[0].user
    for forbidden in (
        "stack-overflow",
        "cwe476",
        "NULL-CHECK",
        "NULL-GUARDED",
        "vuln.elf",
        "fixture",
        "oracle",
        "verdict",
        "verifier",
        "expected_candidate",
    ):
        assert forbidden.lower() not in full_prompt.lower(), forbidden
    assert F.DEFECT_CLASS in calls[0].user
    assert "source_ptr" in calls[0].user and "rdi" in calls[0].user
    assert "ecx" in calls[0].user
    assert "contract.reject_message" in calls[0].system
    prompt_file = (ROOT / "prompts" / "strategy-authoring.v1.md").read_text(encoding="utf-8")
    for forbidden in ("stack-overflow", "cwe476", "NULL-CHECK", "fixture", "rax", "rdi", "ecx"):
        assert forbidden not in prompt_file, forbidden

    # A second, differently bound contract produces a differently bound prompt:
    # nothing about operand names/registers is hard-coded in the builder.
    root2 = tmp_path / "cas2"
    root2.mkdir()
    request2, job2, _contract2 = F.build_authoring_request(
        root2,
        contract_mutator=lambda c: c["site_binding"].__setitem__(
            "operand_map", {"threshold": "r13"}
        ),
        analysis_mutator=lambda a: (
            a.__setitem__("operand_map", {"threshold": "r13"}),
            a["finding"].__setitem__("instruction", "mov r13d, dword ptr [r13]"),
            a["site_window"][0].__setitem__("op_str", "r13d, dword ptr [r13]"),
        ),
    )
    calls2: list = []
    result2 = A.author_strategy(request2, root=root2, transport=F.make_transport(calls=calls2))
    assert result2["status"] == "authored", result2["errors"]
    prompt2 = calls2[0].system + "\n\n" + calls2[0].user
    assert "threshold" in prompt2 and "r13" in prompt2
    assert '"ecx"' not in prompt2 and '"rdi"' not in prompt2
    assert '"source_ptr"' not in prompt2
    assert result2["artifact"]["guard"]["predicate_ir"]["lhs"]["name"] == "threshold"


def test_prompt_excludes_source_secret_oracle_and_verifier_facts(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test-secret-value-123456")
    root = tmp_path / "cas"
    root.mkdir()
    evidence_secret = (
        b'{"source": "fixtures/stack-overflow-01/build/vuln.c", "oracle": "SECRET-ORACLE", '
        b'"verifier": "pipeline/verify/contract_compliance.py"}'
    )
    request, job, _contract = F.build_authoring_request(
        root,
        evidence_bytes=evidence_secret,
        contract_mutator=lambda c: c["stated_criteria"].update(
            {"expected_invalid_stderr": "UNIQUE-EXPECTED-STDERR-42\n"}
        ),
        analysis_mutator=lambda a: a["finding"].update(
            {"evidence": ["site instruction bytes match the contract site binding"]}
        ),
    )
    job["binary"]["original_name"] = "fixtures/stack-overflow-01/build/vuln.c"
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "authored", result["errors"]
    full_prompt = calls[0].system + "\n\n" + calls[0].user
    for leaked in (
        "UNIQUE-EXPECTED-STDERR-42",
        "SECRET-ORACLE",
        "sk-test-secret-value-123456",
        "pipeline/verify",
        "contract_compliance",
        "fixtures/stack-overflow-01",
        "vuln.c",
        "expected_invalid_stderr",
        "expected_valid_exit_code",
        "expected_invalid_exit_code",
        "oracle",
        "verdict",
        "verifier",
        "reg-001",
        "poc-001",
    ):
        assert leaked not in full_prompt, leaked
    serialized = json.dumps(result)
    assert "sk-test-secret-value-123456" not in serialized
    assert "UNIQUE-EXPECTED-STDERR-42" not in serialized


@pytest.mark.parametrize(
    "marker",
    [
        "fixtures/stack-overflow-01/build/vuln.c",
        "#include <stdio.h>",
        "char buf[32]",
        "source: pipeline/verify/contract_compliance.py",
        "the oracle says verified",
        "DEEPSEEK_API_KEY=sk-abcdefghijk",
    ],
)
def test_prompt_policy_refuses_disallowed_source_oracle_material(
    tmp_path: Path, marker: str
) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(
        root,
        analysis_mutator=lambda a: a["finding"].update({"evidence": [marker]}),
    )
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "refused"
    assert result["reason_codes"] == ["prompt_content_rejected"]
    assert result["artifact"] is None
    assert calls == []
    assert marker not in json.dumps(result)


def test_prompt_policy_refuses_secret_value_from_host_env(tmp_path: Path, monkeypatch) -> None:
    secret = "sk-host-secret-value-987654"
    monkeypatch.setenv("DEEPSEEK_API_KEY", secret)
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(
        root,
        analysis_mutator=lambda a: a["finding"].update(
            {"evidence": ["harmless-looking note " + secret]}
        ),
    )
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "refused"
    assert result["reason_codes"] == ["prompt_content_rejected"]
    assert calls == []
    assert secret not in json.dumps(result)


def test_deterministic_replay_from_same_frozen_inputs(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, job, contract = F.build_authoring_request(root)
    result1 = A.author_strategy(request, root=root, transport=F.make_transport())
    result2 = A.author_strategy(request, root=root, transport=F.make_transport())
    assert result1["status"] == result2["status"] == "authored"
    assert result1["strategy_artifact"] == result2["strategy_artifact"]
    assert result1["artifact"] == result2["artifact"]
    assert (
        result1["provenance"]["prompt"]["prompt_sha256"]
        == result2["provenance"]["prompt"]["prompt_sha256"]
    )
    assert (
        result1["review"]["binding"]["binding_digest"]
        == result2["review"]["binding"]["binding_digest"]
    )
    artifact, raw = A.load_strategy_from_cas(root, result1["strategy_artifact"], contract=contract)
    assert artifact == result1["artifact"]
    assert raw == A.canonical_artifact_bytes(result1["artifact"])
    assert (
        A.validate_strategy_artifact(artifact, contract=contract, capability=request["capability"])[
            "valid"
        ]
        is True
    )
