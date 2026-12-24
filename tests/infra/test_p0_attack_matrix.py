"""Tests for the P0 attack-matrix evidence runner (module:infra, 2026-12-24)."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from scripts.audit import p0_attack_matrix as am

ROOT = Path(__file__).resolve().parents[2]
MATRIX_PATH = ROOT / "docs" / "acceptance" / "p0-attack-matrix.json"
EVIDENCE = "tests/conftest.py"
REQUIRED_OUTPUT_FIELDS = (
    "initial_state",
    "injected_failure",
    "expected_state",
    "observed_state",
    "apply_count",
    "persistent_records",
    "recovery_result",
    "evidence_sha256",
    "status",
    "pr_head_status",
    "main_status",
    "acceptance_status",
    "result_class",
    "residual_ref",
    "residual_status",
    "security_interpretation",
)
NODE_RELEASE = (
    "tests/release/test_bundle_and_signatures.py::test_cli_has_no_insecure_bypass_flags"
)
NODE_IMPORT = (
    "tests/test_import_boundaries.py::test_computed_dynamic_import_is_rejected_fail_closed"
)
NODE_SCOPE_A = (
    "tests/app/test_legacy_scope_display.py::"
    "test_tampered_policy_scope_mismatch_leaves_claim_unchanged"
)
NODE_SCOPE_B = (
    "tests/app/test_legacy_scope_display.py::"
    "test_failed_integrity_does_not_get_bounded_legacy_label"
)
NODE_SCOPE_C = (
    "tests/app/test_legacy_scope_display.py::"
    "test_missing_legacy_scope_leaves_claim_unchanged"
)
FAST_NODES = (NODE_RELEASE, NODE_IMPORT, NODE_SCOPE_A)
PR_HEAD_SHA = "0c69af42ed0218a59213f72ae73e4ab23dc9c124"
SG_ADVERSARIAL = "tests/jobs/test_service_guard_adversarial.py"
SG_CRASH = "tests/jobs/test_service_guard_crash_matrix.py"
SG_RECOVERY_NODE = (
    SG_ADVERSARIAL
    + "::test_g01_concurrent_duplicate_must_not_quarantine_inflight_claim"
)
EXPECTED_414 = {
    "REC-03": (
        SG_ADVERSARIAL
        + "::test_g01_concurrent_duplicate_must_not_quarantine_inflight_claim",
        "Recovery",
        1,
    ),
    "REC-04": (
        SG_ADVERSARIAL
        + "::test_g01_unauthorized_execute_must_not_quarantine_inflight_claim",
        "Recovery",
        1,
    ),
    "AUTH-02": (
        SG_ADVERSARIAL
        + "::test_g05_previously_revoked_approval_binding_must_not_be_resurrected",
        "Authorization",
        0,
    ),
    "AUTH-03": (
        SG_ADVERSARIAL
        + "::test_g05_fresh_approval_record_same_binding_is_a_new_authorization",
        "Authorization",
        1,
    ),
    "CAS-02": (
        SG_ADVERSARIAL
        + "::test_g08_schema_reopen_must_detect_missing_immutability_triggers",
        "CAS",
        0,
    ),
    "REC-05": (
        SG_CRASH + "::test_crash_malformed_executor_result_must_quarantine",
        "Recovery",
        1,
    ),
    "AUTH-04": (
        SG_ADVERSARIAL
        + "::test_g12_residual_approval_file_replaced_after_preintent_check"
        + "_not_reread_before_intent",
        "Authorization",
        1,
    ),
    "CAS-03": (
        SG_ADVERSARIAL
        + "::test_g09_record_intent_must_reject_mismatched_embedded_intent_identity",
        "CAS",
        0,
    ),
    "AUTH-05": (
        SG_ADVERSARIAL
        + "::test_g13_guard_rejects_provider_binding_mismatch_and_change",
        "Authorization",
        0,
    ),
    "AUTH-06": (
        SG_ADVERSARIAL
        + "::test_g13_guard_should_reject_provider_binding_for_different_strategy",
        "Authorization",
        0,
    ),
}


EXPECTED_RESULT_CLASSES = {
    "ADM-01": "EXPECTED_SAFE_REJECTION",
    "AUTH-01": "EXPECTED_SAFE_REJECTION",
    "RPL-01": "POSITIVE_CONTROL",
    "CON-01": "POSITIVE_CONTROL",
    "CAS-01": "EXPECTED_SAFE_REJECTION",
    "VER-01": "EXPECTED_SAFE_REJECTION",
    "GST-01": "EXPECTED_SAFE_REJECTION",
    "ORA-01": "EXPECTED_SAFE_REJECTION",
    "GUI-01": "EXPECTED_SAFE_REJECTION",
    "REL-01": "EXPECTED_SAFE_REJECTION",
    "REC-01": "POSITIVE_CONTROL",
    "SUP-01": "EXPECTED_SAFE_REJECTION",
    "GST-02": "NOT_RUN",
    "REC-02": "NOT_RUN",
    "REL-02": "NOT_RUN",
    "REC-03": "POSITIVE_CONTROL",
    "REC-04": "EXPECTED_SAFE_REJECTION",
    "AUTH-02": "EXPECTED_SAFE_REJECTION",
    "AUTH-03": "POSITIVE_CONTROL",
    "CAS-02": "EXPECTED_SAFE_REJECTION",
    "REC-05": "EXPECTED_SAFE_REJECTION",
    "AUTH-04": "EXPECTED_RESIDUAL_REPRODUCTION",
    "CAS-03": "EXPECTED_SAFE_REJECTION",
    "AUTH-05": "EXPECTED_SAFE_REJECTION",
    "AUTH-06": "EXPECTED_SAFE_REJECTION",
}
EXPECTED_AUTH04 = {
    "result_class": "EXPECTED_RESIDUAL_REPRODUCTION",
    "residual_ref": "A414-01",
    "residual_status": "OPEN",
    "apply_count_required": 1,
    "security_interpretation": "RESIDUAL_REPRODUCED",
}


def _case(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "case_id": "TST-01",
        "category": "Admission",
        "test_node": NODE_RELEASE,
        "initial_state": "initial",
        "injected_failure": "injected",
        "expected_state": "FAIL_CLOSED",
        "apply_count_required": 0,
        "evidence_ref": EVIDENCE,
        "pr_head_status": "NOT_RUN",
        "main_status": "PASS",
        "acceptance_status": "PENDING",
        "result_class": "EXPECTED_SAFE_REJECTION",
        "residual_ref": None,
        "residual_status": None,
        "security_interpretation": "SAFE_REJECTION_CONFIRMED",
    }
    if overrides.get("test_node") == "NOT_RUN":
        if "main_status" not in overrides:
            base["main_status"] = "NOT_RUN"
        if "result_class" not in overrides:
            base["result_class"] = "NOT_RUN"
        if "security_interpretation" not in overrides:
            base["security_interpretation"] = "NOT_RUN"
    base.update(overrides)
    return base


def _matrix(cases: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": "p0-attack-matrix-v1",
        "base_main_sha": "4263e242be7c7a8a7ded3658debcb56c81701d6f",
        "cases": cases,
    }


def _write(tmp_path: Path, data: object, name: str = "matrix.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


class FakeRunner:
    def __init__(self, results: dict[str, Any]) -> None:
        self.results = results
        self.calls: list[tuple[str, float]] = []

    def __call__(self, node_id: str, timeout: float) -> Any:
        self.calls.append((node_id, timeout))
        value = self.results[node_id]
        if isinstance(value, Exception):
            raise value
        return value


def _committed() -> dict[str, Any]:
    return json.loads(MATRIX_PATH.read_text(encoding="utf-8"))


def test_committed_matrix_is_valid_and_covers_all_categories() -> None:
    data = _committed()
    assert am.validate_attack_matrix(data) == []
    assert data["schema_version"] == "p0-attack-matrix-v1"
    assert data["base_main_sha"] == "4263e242be7c7a8a7ded3658debcb56c81701d6f"
    cases = data["cases"]
    assert len(cases) == 25
    ids = [case["case_id"] for case in cases]
    assert len(set(ids)) == len(ids)
    assert {case["category"] for case in cases} == set(am.CATEGORIES)
    for category in am.CATEGORIES:
        assert any(case["category"] == category for case in cases), category
    assert all(case["apply_count_required"] in (0, 1) for case in cases)
    assert any(case["test_node"] == "NOT_RUN" for case in cases)
    by_id = {case["case_id"]: case for case in cases}
    assert {case_id: case["result_class"] for case_id, case in by_id.items()} == (
        EXPECTED_RESULT_CLASSES
    )
    for case_id, case in by_id.items():
        result_class = case["result_class"]
        assert result_class in am.RESULT_CLASSES
        assert case["security_interpretation"] == am.RESULT_CLASS_SECURITY[result_class]
        if result_class == "EXPECTED_RESIDUAL_REPRODUCTION":
            assert case_id == "AUTH-04"
            for key, value in EXPECTED_AUTH04.items():
                assert case[key] == value, (key, case[key], value)
            assert "NOT a safe rejection" in data["rules"][-2]
        else:
            assert case["residual_ref"] is None, case_id
            assert case["residual_status"] is None, case_id
            assert case["security_interpretation"] != "RESIDUAL_REPRODUCED", case_id
        if result_class == "NOT_RUN":
            assert case["test_node"] == "NOT_RUN", case_id
        if case["test_node"] == "NOT_RUN":
            assert result_class == "NOT_RUN", case_id
    assert sum(1 for c in cases if c["result_class"] == "EXPECTED_SAFE_REJECTION") == 16
    assert sum(1 for c in cases if c["result_class"] == "POSITIVE_CONTROL") == 5
    assert sum(1 for c in cases if c["result_class"] == "EXPECTED_RESIDUAL_REPRODUCTION") == 1
    assert sum(1 for c in cases if c["result_class"] == "NOT_RUN") == 3
    assert set(EXPECTED_414).issubset(by_id)
    for case_id, (node, category, apply_count) in EXPECTED_414.items():
        case = by_id[case_id]
        assert case["test_node"] == node
        assert case["category"] == category
        assert case["apply_count_required"] == apply_count
        assert case["pr_head_status"] == "PR_HEAD_OBSERVED"
        assert case["pr_head_sha"] == PR_HEAD_SHA
        assert case["main_status"] == "NOT_RUN"
        assert case["acceptance_status"] == "PENDING"
        assert case["test_node"] in (SG_ADVERSARIAL, SG_CRASH) or case["test_node"].startswith(
            (SG_ADVERSARIAL + "::", SG_CRASH + "::")
        )
        path_part, _, test_name = case["test_node"].partition("::")
        assert path_part in {SG_ADVERSARIAL, SG_CRASH}
        assert test_name.startswith("test_")
        # PR-head-only nodes are absent on main 4263e242; they can never PASS here.
        assert not (ROOT / path_part).exists(), path_part
    for case_id, case in by_id.items():
        if case_id in EXPECTED_414:
            continue
        assert case["pr_head_status"] == "NOT_RUN"
        assert case["acceptance_status"] == "PENDING"
        if case["test_node"] == "NOT_RUN":
            assert case["main_status"] == "NOT_RUN"
        else:
            assert case["main_status"] == "PASS"
            assert case["apply_count_required"] == 0
    for case in cases:
        assert case["pr_head_status"] in am.PR_HEAD_STATUSES
        assert case["main_status"] in am.MAIN_STATUSES
        assert case["acceptance_status"] == "PENDING"
        assert case["acceptance_status"] not in {"ACCEPTED", "PASS", "APPROVED"}
        if case["evidence_ref"] != "NOT_RUN":
            assert (ROOT / case["evidence_ref"]).is_file(), case["evidence_ref"]
        node = case["test_node"]
        if node == "NOT_RUN" or case["main_status"] == "NOT_RUN":
            continue
        path_part, _, test_name = node.partition("::")
        test_file = ROOT / path_part
        assert test_file.is_file(), node
        assert f"def {test_name}(" in test_file.read_text(encoding="utf-8"), node


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        (lambda d: d.update(schema_version="bad"), "bad_schema_version"),
        (lambda d: d.update(cases=[]), "cases_missing_or_empty"),
        (lambda d: d["cases"].extend([copy.deepcopy(d["cases"][0])]), "duplicate_case_id"),
        (lambda d: d["cases"][0].update(category="NotACategory"), "bad_category"),
        (
            lambda d: d["cases"][0].update(test_node="tests/x.py::test_ok; rm -rf /"),
            "test_node_not_whitelisted",
        ),
        (lambda d: d["cases"][0].update(test_node="-k foo"), "test_node_not_whitelisted"),
        (
            lambda d: d["cases"][0].update(test_node="/tmp/x.py::test_ok"),
            "test_node_not_whitelisted",
        ),
        (
            lambda d: d["cases"][0].update(test_node="tests/../tests/x.py::test_ok"),
            "test_node_not_whitelisted",
        ),
        (
            lambda d: d["cases"][0].update(test_node="scripts/check_modules.py::main"),
            "test_node_not_whitelisted",
        ),
        (
            lambda d: d["cases"][0].update(test_node="tests/x.py"),
            "test_node_not_whitelisted",
        ),
        (lambda d: d["cases"][0].update(apply_count_required=-1), "bad_apply_count_required"),
        (lambda d: d["cases"][0].update(apply_count_required=True), "bad_apply_count_required"),
        (
            lambda d: d["cases"][0].update(apply_count_required="0"),
            "bad_apply_count_required",
        ),
        (lambda d: d["cases"][0].update(evidence_ref="../secret.md"), "bad_evidence_ref"),
        (lambda d: d["cases"][0].update(evidence_ref="/etc/passwd"), "bad_evidence_ref"),
        (lambda d: d["cases"][0].update(injected_failure=" "), "bad_injected_failure"),
        (lambda d: d["cases"][0].pop("expected_state"), "missing_field:expected_state"),
        (lambda d: d["cases"][0].pop("pr_head_status"), "missing_field:pr_head_status"),
        (
            lambda d: d["cases"][0].update(pr_head_status="PASS"),
            "bad_pr_head_status",
        ),
        (lambda d: d["cases"][0].update(main_status="MAIN"), "bad_main_status"),
        (
            lambda d: d["cases"][0].update(acceptance_status="ACCEPTED"),
            "acceptance_status_must_be_pending",
        ),
        (
            lambda d: d["cases"][0].update(acceptance_status="PASS"),
            "acceptance_status_must_be_pending",
        ),
        (
            lambda d: d["cases"][0].update(
                test_node="NOT_RUN", main_status="PASS"
            ),
            "not_run_node_main_status_must_not_be_pass",
        ),
        (
            lambda d: d["cases"][0].update(
                pr_head_status="PR_HEAD_OBSERVED", pr_head_sha="not-a-sha"
            ),
            "bad_pr_head_sha",
        ),
        (lambda d: d["cases"][0].pop("result_class"), "missing_field:result_class"),
        (lambda d: d["cases"][0].update(result_class="SAFE"), "bad_result_class"),
        (
            lambda d: d["cases"][0].pop("security_interpretation"),
            "missing_field:security_interpretation",
        ),
        (
            lambda d: d["cases"][0].update(security_interpretation="UNKNOWN"),
            "security_interpretation_must_match_result_class",
        ),
        (
            lambda d: d["cases"][0].update(residual_ref="A414-01"),
            "residual_ref_only_allowed_for_residual_reproduction",
        ),
        (
            lambda d: d["cases"][0].update(residual_status="OPEN"),
            "residual_status_only_allowed_for_residual_reproduction",
        ),
        (
            lambda d: next(
                c for c in d["cases"] if c["case_id"] == "AUTH-04"
            ).update(security_interpretation="SAFE_REJECTION_CONFIRMED"),
            "residual_reproduction_must_not_be_marked_safe_rejection",
        ),
        (
            lambda d: next(
                c for c in d["cases"] if c["case_id"] == "AUTH-04"
            ).update(security_interpretation="REMEDIATION_CLOSED"),
            "residual_reproduction_must_not_be_marked_safe_rejection",
        ),
        (
            lambda d: next(
                c for c in d["cases"] if c["case_id"] == "AUTH-04"
            ).update(residual_status="FIXED"),
            "residual_status_must_be_open_for_residual_reproduction",
        ),
        (
            lambda d: next(
                c for c in d["cases"] if c["case_id"] == "AUTH-04"
            ).update(residual_status="CLOSED"),
            "residual_status_must_be_open_for_residual_reproduction",
        ),
        (
            lambda d: next(
                c for c in d["cases"] if c["case_id"] == "AUTH-04"
            ).update(acceptance_status="ACCEPTED"),
            "acceptance_status_must_be_pending",
        ),
        (
            lambda d: next(
                c for c in d["cases"] if c["case_id"] == "AUTH-04"
            ).update(result_class="EXPECTED_SAFE_REJECTION"),
            "residual_ref_only_allowed_for_residual_reproduction",
        ),
        (
            lambda d: next(
                c for c in d["cases"] if c["case_id"] == "AUTH-04"
            ).update(apply_count_required=0),
            "residual_reproduction_requires_apply_count_at_least_one",
        ),
        (
            lambda d: next(
                c for c in d["cases"] if c["case_id"] == "AUTH-04"
            ).update(residual_ref=""),
            "residual_ref_required_for_residual_reproduction",
        ),
        (
            lambda d: next(
                c for c in d["cases"] if c["case_id"] == "GST-02"
            ).update(result_class="EXPECTED_SAFE_REJECTION"),
            "not_run_node_requires_not_run_result_class",
        ),
        (
            lambda d: next(
                c for c in d["cases"] if c["case_id"] == "ADM-01"
            ).update(result_class="NOT_RUN"),
            "not_run_result_class_requires_not_run_node",
        ),
        (lambda d: d["cases"].__setitem__(0, "not-an-object"), "not_object"),
        (lambda d: d.update(base_main_sha="bad"), "bad_base_main_sha"),
    ],
)
def test_matrix_validation_rejects_malformed_or_unsafe_cases(
    tmp_path: Path, mutation: Any, expected: str
) -> None:
    data = _committed()
    mutation(data)
    assert any(expected in problem for problem in am.validate_attack_matrix(data))
    path = _write(tmp_path, data)
    fake = FakeRunner({})
    with pytest.raises(am.AttackMatrixError) as error:
        am.run_attack_matrix(path, root=ROOT, node_runner=fake)
    assert any(expected in problem for problem in error.value.problems)
    assert fake.calls == []


def test_real_runner_is_rejected_for_unsafe_node_ids_before_subprocess(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = []
    monkeypatch.setattr(
        am.subprocess, "run", lambda *a, **k: called.append((a, k))
    )
    result = am.run_pytest_node("tests/x.py::test_ok; rm -rf /", timeout=5)
    assert result.status == "UNKNOWN"
    assert result.detail == "node_not_whitelisted"
    assert called == []


def test_fake_runner_pass_fail_not_run_unknown_and_output_fields(tmp_path: Path) -> None:
    cases = [
        _case(case_id="TST-01", test_node=NODE_RELEASE),
        _case(case_id="TST-02", test_node=NODE_IMPORT),
        _case(case_id="TST-03", test_node=NODE_SCOPE_A),
        _case(case_id="TST-04", test_node=NODE_SCOPE_B),
    ]
    path = _write(tmp_path, _matrix(cases))
    fake = FakeRunner(
        {
            NODE_RELEASE: am.NodeResult(
                status="PASS",
                exit_code=0,
                observed_state="FAIL_CLOSED",
                apply_count=0,
                persistent_records=[],
                recovery_result="not_required",
            ),
            NODE_IMPORT: am.NodeResult(status="FAIL", exit_code=1),
            NODE_SCOPE_A: am.NodeResult(status="NOT_RUN", exit_code=5),
            NODE_SCOPE_B: am.NodeResult(status="UNKNOWN", detail="timeout"),
        }
    )
    report = am.run_attack_matrix(path, root=ROOT, node_runner=fake, timeout=7.0)
    assert fake.calls == [
        (NODE_RELEASE, 7.0),
        (NODE_IMPORT, 7.0),
        (NODE_SCOPE_A, 7.0),
        (NODE_SCOPE_B, 7.0),
    ]
    assert report["counts"] == {"PASS": 1, "FAIL": 1, "NOT_RUN": 1, "UNKNOWN": 1}
    assert report["aggregate_status"] == "FAIL"
    assert report["acceptance_claims"] is False
    assert report["acceptance_writes"] is False
    rows = {row["case_id"]: row for row in report["cases"]}
    for row in rows.values():
        for field in REQUIRED_OUTPUT_FIELDS:
            assert field in row, field
        assert row["status"] in am.STATUSES
        assert row["evidence_sha256"] == hashlib.sha256(
            (ROOT / EVIDENCE).read_bytes()
        ).hexdigest()
    passed = rows["TST-01"]
    assert passed["status"] == "PASS"
    assert passed["observed_state"] == "FAIL_CLOSED"
    assert passed["apply_count"] == 0
    assert passed["apply_count_basis"] == "runner_observation"
    assert passed["persistent_records"] == []
    assert passed["recovery_result"] == "not_required"
    assert passed["pr_head_status"] == "NOT_RUN"
    assert passed["main_status"] == "PASS"
    assert passed["acceptance_status"] == "PENDING"
    failed = rows["TST-02"]
    assert failed["status"] == "FAIL"
    assert failed["observed_state"] == "UNEXPECTED_STATE"
    assert failed["apply_count"] is None
    assert failed["main_status"] == "FAIL"
    assert failed["acceptance_status"] == "PENDING"
    not_run = rows["TST-03"]
    assert not_run["status"] == "NOT_RUN"
    assert not_run["observed_state"] == "NOT_RUN"
    assert not_run["apply_count"] is None
    assert not_run["main_status"] == "NOT_RUN"
    unknown = rows["TST-04"]
    assert unknown["status"] == "UNKNOWN"
    assert unknown["observed_state"] == "UNKNOWN"
    assert "timeout" in unknown["reason"]
    assert unknown["main_status"] == "UNKNOWN"
    assert report["pr_head_status_vocabulary"] == list(am.PR_HEAD_STATUSES)
    assert report["main_status_vocabulary"] == list(am.MAIN_STATUSES)
    assert report["acceptance_status_vocabulary"] == ["PENDING"]


def test_pass_defaults_and_observation_mismatches_fail(tmp_path: Path) -> None:
    cases = [
        _case(case_id="TST-01", test_node=NODE_RELEASE),
        _case(case_id="TST-02", test_node=NODE_IMPORT),
        _case(
            case_id="TST-03",
            test_node=NODE_SCOPE_A,
            apply_count_required=0,
        ),
        _case(case_id="TST-04", test_node=NODE_SCOPE_B),
        _case(case_id="TST-05", test_node=NODE_SCOPE_C),
    ]
    path = _write(tmp_path, _matrix(cases))
    fake = FakeRunner(
        {
            NODE_RELEASE: am.NodeResult(status="PASS", exit_code=0),
            NODE_IMPORT: am.NodeResult(
                status="PASS", exit_code=0, observed_state="WRONG"
            ),
            NODE_SCOPE_A: am.NodeResult(
                status="PASS", exit_code=0, apply_count=1
            ),
            NODE_SCOPE_B: {"status": "PASS", "exit_code": 0},
            NODE_SCOPE_C: RuntimeError("runner exploded"),
        }
    )
    report = am.run_attack_matrix(path, root=ROOT, node_runner=fake)
    rows = {row["case_id"]: row for row in report["cases"]}
    default = rows["TST-01"]
    assert default["status"] == "PASS"
    assert default["observed_state"] == "FAIL_CLOSED"
    assert default["apply_count"] == 0
    assert default["apply_count_basis"] == "pytest_node_assertion"
    assert default["persistent_records"] == am.NOT_MEASURED
    assert default["recovery_result"] == am.NOT_MEASURED
    bad_state = rows["TST-02"]
    assert bad_state["status"] == "FAIL"
    assert bad_state["observed_state"] == "WRONG"
    assert "observed_state_mismatch" in bad_state["reason"]
    bad_count = rows["TST-03"]
    assert bad_count["status"] == "FAIL"
    assert bad_count["apply_count"] == 1
    assert bad_count["apply_count_basis"] == "runner_observation"
    assert "apply_count_mismatch" in bad_count["reason"]
    assert rows["TST-04"]["status"] == "PASS"
    exploded = rows["TST-05"]
    assert exploded["status"] == "UNKNOWN"
    assert "runner_error:RuntimeError" in exploded["reason"]


def test_not_run_placeholder_and_missing_evidence_fail_closed(tmp_path: Path) -> None:
    cases = [
        _case(
            case_id="TST-01",
            test_node="NOT_RUN",
            expected_state="NOT_RUN_EXPECTED",
            evidence_ref="NOT_RUN",
        ),
        _case(
            case_id="TST-02",
            test_node=NODE_RELEASE,
            evidence_ref="tests/does-not-exist.md",
        ),
        _case(
            case_id="TST-03",
            test_node=NODE_RELEASE,
            evidence_ref="NOT_RUN",
        ),
        _case(
            case_id="TST-04",
            test_node="NOT_RUN",
            evidence_ref="tests/does-not-exist.md",
        ),
    ]
    path = _write(tmp_path, _matrix(cases))
    fake = FakeRunner({NODE_RELEASE: am.NodeResult(status="PASS")})
    report = am.run_attack_matrix(path, root=ROOT, node_runner=fake)
    assert fake.calls == [
        (NODE_RELEASE, 120.0),
        (NODE_RELEASE, 120.0),
    ]
    rows = {row["case_id"]: row for row in report["cases"]}
    placeholder = rows["TST-01"]
    assert placeholder["status"] == "NOT_RUN"
    assert placeholder["observed_state"] == "NOT_RUN"
    assert placeholder["apply_count"] is None
    assert placeholder["evidence_sha256"] is None
    assert placeholder["persistent_records"] == "NOT_RUN"
    assert placeholder["main_status"] == "NOT_RUN"
    assert placeholder["acceptance_status"] == "PENDING"
    missing = rows["TST-02"]
    assert missing["status"] == "UNKNOWN"
    assert missing["observed_state"] == "UNKNOWN"
    assert missing["evidence_sha256"] is None
    assert "evidence_ref_missing" in missing["reason"]
    assert missing["apply_count"] is None
    assert missing["main_status"] == "UNKNOWN"
    no_evidence = rows["TST-03"]
    assert no_evidence["status"] == "UNKNOWN"
    assert "evidence_ref_not_run" in no_evidence["reason"]
    assert no_evidence["main_status"] == "UNKNOWN"
    missing_not_run = rows["TST-04"]
    assert missing_not_run["status"] == "UNKNOWN"
    assert missing_not_run["evidence_sha256"] is None
    assert missing_not_run["main_status"] == "NOT_RUN"
    assert missing_not_run["acceptance_status"] == "PENDING"


def test_committed_matrix_with_fake_runner_marks_not_run_placeholders() -> None:
    data = _committed()
    main_nodes = [
        case["test_node"]
        for case in data["cases"]
        if case["test_node"] != "NOT_RUN" and case["main_status"] != "NOT_RUN"
    ]
    fake = FakeRunner(
        {node: am.NodeResult(status="PASS", exit_code=0) for node in main_nodes}
    )
    report = am.run_attack_matrix(MATRIX_PATH, root=ROOT, node_runner=fake)
    # PR-head-only #414 nodes and NOT_RUN placeholders are never executed on main.
    assert [call[0] for call in fake.calls] == main_nodes
    assert len(fake.calls) == 12
    assert report["counts"] == {"PASS": 12, "FAIL": 0, "NOT_RUN": 13, "UNKNOWN": 0}
    assert report["aggregate_status"] == "NOT_RUN"
    rows = {row["case_id"]: row for row in report["cases"]}
    for placeholder in ("GST-02", "REC-02", "REL-02"):
        assert rows[placeholder]["status"] == "NOT_RUN"
        assert rows[placeholder]["main_status"] == "NOT_RUN"
        assert rows[placeholder]["pr_head_status"] == "NOT_RUN"
        assert rows[placeholder]["acceptance_status"] == "PENDING"
        assert rows[placeholder]["result_class"] == "NOT_RUN"
        assert rows[placeholder]["security_interpretation"] == "NOT_RUN"
        assert rows[placeholder]["residual_ref"] is None
    for case_id in EXPECTED_414:
        row = rows[case_id]
        assert row["status"] == "NOT_RUN", row
        assert row["main_status"] == "NOT_RUN", row
        assert row["pr_head_status"] == "PR_HEAD_OBSERVED", row
        assert row["pr_head_sha"] == PR_HEAD_SHA
        assert row["acceptance_status"] == "PENDING"
        assert row["apply_count"] is None
        assert "node_absent_on_main" in row["reason"]
        assert row["result_class"] == EXPECTED_RESULT_CLASSES[case_id]
        assert row["security_interpretation"] in am.SECURITY_INTERPRETATIONS
    auth04 = rows["AUTH-04"]
    assert auth04["status"] == "NOT_RUN"
    assert auth04["main_status"] == "NOT_RUN"
    assert auth04["acceptance_status"] == "PENDING"
    assert auth04["result_class"] == "EXPECTED_RESIDUAL_REPRODUCTION"
    assert auth04["residual_ref"] == "A414-01"
    assert auth04["residual_status"] == "OPEN"
    assert auth04["security_interpretation"] == "RESIDUAL_REPRODUCED"
    assert auth04["apply_count_required"] == 1
    assert auth04["apply_count"] is None
    assert {row["category"] for row in report["cases"]} == set(am.CATEGORIES)
    for row in report["cases"]:
        for field in REQUIRED_OUTPUT_FIELDS:
            assert field in row, field
        assert row["acceptance_status"] == "PENDING"
        assert row["main_status"] in am.MAIN_STATUSES
        assert row["pr_head_status"] in am.PR_HEAD_STATUSES
        assert row["result_class"] in am.RESULT_CLASSES
        assert row["security_interpretation"] in am.SECURITY_INTERPRETATIONS
    md = am.render_markdown(report)
    for field in REQUIRED_OUTPUT_FIELDS:
        assert field in md, field
    assert "not M1 acceptance" in md
    assert "GST-02 — Guest — NOT_RUN" in md
    assert "REC-03 — Recovery — NOT_RUN" in md
    assert "PR_HEAD_OBSERVED" in md
    assert "EXPECTED_RESIDUAL_REPRODUCTION" in md
    assert "RESIDUAL_REPRODUCED" in md
    assert "A414-01" in md
    assert report["result_class_vocabulary"] == list(am.RESULT_CLASSES)
    assert report["security_interpretation_vocabulary"] == list(
        am.SECURITY_INTERPRETATIONS
    )


def test_414_pr_head_cases_are_not_run_on_main_and_never_pass(tmp_path: Path) -> None:
    data = _committed()
    cases = [case for case in data["cases"] if case["case_id"] in EXPECTED_414]
    assert len(cases) == 10
    path = _write(tmp_path, _matrix(cases))
    # Real runner: the #414 nodes are absent on main, so no pytest subprocess is
    # needed and every case must be NOT_RUN (never PASS) on main.
    report = am.run_attack_matrix(path, root=ROOT)
    assert report["counts"] == {"PASS": 0, "FAIL": 0, "NOT_RUN": 10, "UNKNOWN": 0}
    assert report["aggregate_status"] == "NOT_RUN"
    for row in report["cases"]:
        assert row["status"] == "NOT_RUN", row
        assert row["main_status"] == "NOT_RUN", row
        assert row["pr_head_status"] == "PR_HEAD_OBSERVED", row
        assert row["pr_head_sha"] == PR_HEAD_SHA
        assert row["acceptance_status"] == "PENDING"
        assert row["apply_count"] is None
        assert "node_absent_on_main" in row["reason"]
        assert row["status"] != "PASS"
        assert row["result_class"] == EXPECTED_RESULT_CLASSES[row["case_id"]]
        for field in REQUIRED_OUTPUT_FIELDS:
            assert field in row, field
    auth04 = next(row for row in report["cases"] if row["case_id"] == "AUTH-04")
    assert auth04["result_class"] == "EXPECTED_RESIDUAL_REPRODUCTION"
    assert auth04["residual_ref"] == "A414-01"
    assert auth04["residual_status"] == "OPEN"
    assert auth04["security_interpretation"] == "RESIDUAL_REPRODUCED"
    assert auth04["apply_count_required"] == 1
    assert auth04["status"] == "NOT_RUN"
    assert auth04["main_status"] == "NOT_RUN"
    assert auth04["acceptance_status"] == "PENDING"
    md = am.render_markdown(report)
    assert "PR_HEAD_OBSERVED" in md
    assert "acceptance_status" in md
    assert "EXPECTED_RESIDUAL_REPRODUCTION" in md
    assert "RESIDUAL_REPRODUCED" in md


def test_residual_reproduction_case_output_and_apply_count(tmp_path: Path) -> None:
    case = _case(
        case_id="TST-04",
        test_node=NODE_RELEASE,
        result_class="EXPECTED_RESIDUAL_REPRODUCTION",
        residual_ref="A414-01",
        residual_status="OPEN",
        apply_count_required=1,
        security_interpretation="RESIDUAL_REPRODUCED",
        expected_state="RESIDUAL_REPRODUCED_STATE",
    )
    path = _write(tmp_path, _matrix([case]))
    fake = FakeRunner(
        {
            NODE_RELEASE: am.NodeResult(
                status="PASS", exit_code=0, observed_state="RESIDUAL_REPRODUCED_STATE"
            )
        }
    )
    report = am.run_attack_matrix(path, root=ROOT, node_runner=fake)
    row = report["cases"][0]
    assert row["status"] == "PASS"
    assert row["result_class"] == "EXPECTED_RESIDUAL_REPRODUCTION"
    assert row["residual_ref"] == "A414-01"
    assert row["residual_status"] == "OPEN"
    assert row["security_interpretation"] == "RESIDUAL_REPRODUCED"
    assert row["apply_count"] == 1
    assert row["apply_count_basis"] == "pytest_node_assertion"
    assert row["acceptance_status"] == "PENDING"
    assert row["main_status"] == "PASS"

    path2 = _write(
        tmp_path,
        _matrix([case]),
        name="residual-apply-zero.json",
    )
    fake2 = FakeRunner(
        {
            NODE_RELEASE: am.NodeResult(
                status="PASS",
                exit_code=0,
                observed_state="RESIDUAL_REPRODUCED_STATE",
                apply_count=0,
            )
        }
    )
    report2 = am.run_attack_matrix(path2, root=ROOT, node_runner=fake2)
    row2 = report2["cases"][0]
    assert row2["status"] == "FAIL"
    assert "apply_count_mismatch" in row2["reason"]
    assert row2["apply_count"] == 0
    assert row2["result_class"] == "EXPECTED_RESIDUAL_REPRODUCTION"
    assert row2["security_interpretation"] == "RESIDUAL_REPRODUCED"


def test_declared_main_not_run_skips_runner_even_for_present_node(tmp_path: Path) -> None:
    case = _case(
        case_id="TST-01",
        test_node=NODE_RELEASE,
        main_status="NOT_RUN",
        pr_head_status="PR_HEAD_OBSERVED",
        pr_head_sha=PR_HEAD_SHA,
    )
    path = _write(tmp_path, _matrix([case]))
    fake = FakeRunner({NODE_RELEASE: am.NodeResult(status="PASS", exit_code=0)})
    report = am.run_attack_matrix(path, root=ROOT, node_runner=fake)
    assert fake.calls == []
    row = report["cases"][0]
    assert row["status"] == "NOT_RUN"
    assert row["main_status"] == "NOT_RUN"
    assert row["pr_head_status"] == "PR_HEAD_OBSERVED"
    assert row["acceptance_status"] == "PENDING"
    assert row["apply_count"] is None
    assert row["reason"] == "declared_not_run_on_main"


def test_pytest_command_is_fixed_and_node_is_last() -> None:
    node = "tests/fake.py::test_ok"
    cmd = am._pytest_command(node, Path("/tmp/junit.xml"))
    assert isinstance(cmd, list)
    assert cmd[0] == sys.executable
    assert cmd[1:3] == ["-m", "pytest"]
    assert cmd[-1] == node
    assert "--junitxml" in cmd
    assert cmd[cmd.index("--junitxml") + 1] == "/tmp/junit.xml"
    assert list(am.FIXED_PYTEST_ARGS) == cmd[3:-3]
    assert "not guest" in cmd
    source = (ROOT / "scripts" / "audit" / "p0_attack_matrix.py").read_text(
        encoding="utf-8"
    )
    assert "shell=True" not in source
    assert "shell=False" in source


def _junit(tests: int, failures: int = 0, errors: int = 0, skipped: int = 0) -> str:
    return (
        "<testsuites>"
        f'<testsuite tests="{tests}" failures="{failures}" errors="{errors}" '
        f'skipped="{skipped}"><testcase name="t"/></testsuite></testsuites>'
    )


@pytest.mark.parametrize(
    ("xml_body", "returncode", "expected"),
    [
        (_junit(1), 0, "PASS"),
        (_junit(1, failures=1), 1, "FAIL"),
        (_junit(1, errors=1), 1, "FAIL"),
        (_junit(1, skipped=1), 0, "NOT_RUN"),
        (_junit(2, skipped=1), 0, "UNKNOWN"),
        (_junit(0), 0, "NOT_RUN"),
        (_junit(1), 2, "UNKNOWN"),
        (None, 5, "NOT_RUN"),
        (None, 1, "UNKNOWN"),
        ("not xml", 0, "UNKNOWN"),
    ],
)
def test_run_pytest_node_maps_junit_to_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    xml_body: str | None,
    returncode: int,
    expected: str,
) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    captured: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        junit = Path(cmd[cmd.index("--junitxml") + 1])
        if xml_body is not None:
            junit.write_text(xml_body, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, returncode, stdout="out", stderr="")

    monkeypatch.setattr(am.subprocess, "run", fake_run)
    result = am.run_pytest_node("tests/fake.py::test_ok", timeout=3.5, root=root)
    assert result.status == expected
    assert captured["cmd"][-1] == "tests/fake.py::test_ok"
    assert captured["cmd"][1:3] == ["-m", "pytest"]
    assert captured["kwargs"]["cwd"] == str(root)
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] == 3.5
    assert captured["kwargs"]["check"] is False


def test_run_pytest_node_timeout_and_oserror_are_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def timeout_run(cmd: list[str], **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 1))

    monkeypatch.setattr(am.subprocess, "run", timeout_run)
    result = am.run_pytest_node("tests/fake.py::test_ok", timeout=1)
    assert result.status == "UNKNOWN"
    assert result.detail == "pytest_timeout"

    def oserror_run(cmd: list[str], **kwargs: Any) -> Any:
        raise OSError("exec failed")

    monkeypatch.setattr(am.subprocess, "run", oserror_run)
    result = am.run_pytest_node("tests/fake.py::test_ok", timeout=1)
    assert result.status == "UNKNOWN"
    assert result.detail.startswith("pytest_exec_error:")


def test_real_fast_nodes_pass_with_real_runner(tmp_path: Path) -> None:
    cases = [
        _case(case_id=f"TST-{index + 1:02d}", test_node=node, evidence_ref=EVIDENCE)
        for index, node in enumerate(FAST_NODES)
    ]
    path = _write(tmp_path, _matrix(cases))
    report = am.run_attack_matrix(path, root=ROOT, timeout=60.0)
    assert report["counts"] == {"PASS": 3, "FAIL": 0, "NOT_RUN": 0, "UNKNOWN": 0}
    assert report["aggregate_status"] == "PASS"
    for row in report["cases"]:
        assert row["status"] == "PASS", row
        assert row["observed_state"] == "FAIL_CLOSED"
        assert row["apply_count"] == 0
        assert row["apply_count_basis"] == "pytest_node_assertion"
        assert len(row["evidence_sha256"] or "") == 64
        assert row["main_status"] == "PASS"
        assert row["pr_head_status"] == "NOT_RUN"
        assert row["acceptance_status"] == "PENDING"
        assert row["result_class"] == "EXPECTED_SAFE_REJECTION"
        assert row["security_interpretation"] == "SAFE_REJECTION_CONFIRMED"
        assert row["residual_ref"] is None
        assert row["residual_status"] is None


def test_cli_outputs_json_md_and_rejects_acceptance_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write(
        tmp_path,
        _matrix([_case(case_id="TST-01", test_node=NODE_RELEASE)]),
    )
    monkeypatch.setattr(
        am, "run_pytest_node", lambda node, timeout: am.NodeResult(status="PASS")
    )
    assert am.main(["--matrix", str(path), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["counts"]["PASS"] == 1
    assert payload["cases"][0]["status"] == "PASS"
    assert payload["cases"][0]["main_status"] == "PASS"
    assert payload["cases"][0]["pr_head_status"] == "NOT_RUN"
    assert payload["cases"][0]["acceptance_status"] == "PENDING"

    assert am.main(["--matrix", str(path), "--format", "md"]) == 0
    md = capsys.readouterr().out
    assert "# P0 Attack Matrix Result" in md
    assert "not M1 acceptance" in md
    assert "persistent_records" in md and "recovery_result" in md

    out_path = tmp_path / "out" / "result.json"
    assert am.main(["--matrix", str(path), "--out", str(out_path)]) == 0
    assert json.loads(out_path.read_text(encoding="utf-8"))["counts"]["PASS"] == 1
    capsys.readouterr()

    acceptance_dir = ROOT / "docs" / "acceptance"
    before = {
        item.name: hashlib.sha256(item.read_bytes()).hexdigest()
        for item in acceptance_dir.iterdir()
        if item.is_file()
    }
    forbidden = acceptance_dir / "p0-attack-matrix.json"
    assert am.main(["--matrix", str(path), "--out", str(forbidden)]) == 2
    err = capsys.readouterr()
    assert "acceptance_write_forbidden" in err.err
    assert forbidden.read_bytes() == MATRIX_PATH.read_bytes()
    after = {
        item.name: hashlib.sha256(item.read_bytes()).hexdigest()
        for item in acceptance_dir.iterdir()
        if item.is_file()
    }
    assert after == before
    assert not (acceptance_dir / "written-by-test.json").exists()


def test_cli_exit_codes_for_fail_not_run_and_invalid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write(
        tmp_path,
        _matrix([_case(case_id="TST-01", test_node=NODE_RELEASE)]),
    )
    monkeypatch.setattr(
        am, "run_pytest_node", lambda node, timeout: am.NodeResult(status="FAIL")
    )
    assert am.main(["--matrix", str(path)]) == 1
    capsys.readouterr()
    monkeypatch.setattr(
        am, "run_pytest_node", lambda node, timeout: am.NodeResult(status="NOT_RUN")
    )
    assert am.main(["--matrix", str(path)]) == 3
    capsys.readouterr()
    bad = _write(tmp_path, _matrix([_case(test_node="bad node")]), name="bad.json")
    assert am.main(["--matrix", str(bad)]) == 2
    err = capsys.readouterr()
    assert "attack_matrix_invalid" in err.err
    assert "test_node_not_whitelisted" in err.err
