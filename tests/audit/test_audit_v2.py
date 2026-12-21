"""Tests for the contract-v2 audit report, harness and fixture-dir mode."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import uuid
from pathlib import Path
from unittest import mock

import jsonschema
import pytest

from pipeline.audit import RUBRIC, build_report, run_audit
from pipeline.audit import __main__ as audit_main
from pipeline.audit.__main__ import _load_v2_poc

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "fixtures" / "null-deref-01"
CONTRACT = json.loads((FIXTURE_DIR / "contract.json").read_text(encoding="utf-8"))
MANIFEST = json.loads(
    (FIXTURE_DIR / "fixture-manifest.json").read_text(encoding="utf-8")
)
LEGACY_CONTRACT = json.loads(
    (ROOT / "fixtures" / "stack-overflow-01" / "contract.json").read_text(
        encoding="utf-8"
    )
)
CONTRACT_SHA = hashlib.sha256((FIXTURE_DIR / "contract.json").read_bytes()).hexdigest()
POC = {"input": "A" * 64, "observed_output": {"signal": "SIGSEGV"}}

V1_REPORT_KEYS = {
    "schema_version",
    "report_id",
    "date",
    "fixture_sha256",
    "contract_sha256",
    "corpus_sha256",
    "model",
    "prompt_sha256",
    "runs",
    "selected_plan",
    "reviewer_scores",
    "correctness_established",
    "decision",
    "rationale",
    "limitations",
}


def _sample_runs() -> list[dict]:
    return [
        {
            "run_index": 1,
            "schema_valid": True,
            "plan_sha256": "b" * 64,
            "score": 86,
            "critical_errors": [],
            "usable": True,
            "notes": "complete plan",
        },
        {
            "run_index": 2,
            "schema_valid": False,
            "plan_sha256": None,
            "score": None,
            "critical_errors": ["invalid JSON"],
            "usable": False,
            "notes": "kept in the table",
        },
        {
            "run_index": 3,
            "schema_valid": True,
            "plan_sha256": "c" * 64,
            "score": 74,
            "critical_errors": ["ignores the invalid-path criterion"],
            "usable": True,
            "notes": "covers the wrong path",
        },
    ]


def _report_kwargs(**overrides) -> dict:
    kwargs = {
        "report_id": "audit-v2-test-01",
        "date": "2026-12-03",
        "fixture_sha256": "9f" * 32,
        "contract_sha256": "85" * 32,
        "corpus_sha256": "fa" * 32,
        "provider": "deepseek",
        "model_name": "deepseek-chat",
        "temperature": 0,
        "prompt_sha256": "1" * 64,
        "runs": _sample_runs(),
        "selected_plan": {
            "run_index": 1,
            "plan_sha256": "b" * 64,
            "summary": "guard",
        },
        "reviewer_scores": {"m1": 86, "m5": 82, "resolved": 84},
        "correctness_established": True,
        "decision": "proceed",
        "rationale": "covers every stated criterion",
        "limitations": ["one fixture, three runs"],
    }
    kwargs.update(overrides)
    return kwargs


def _fake_record(plan: dict | None = None) -> dict:
    return {
        "run_index": 1,
        "schema_valid": True,
        "plan_sha256": "2" * 64,
        "prompt_sha256": "1" * 64,
        "model": "deepseek-chat",
        "usage": {"total_tokens": 10},
        "plan": plan if plan is not None else {"schema_version": 2},
        "raw": "{}",
        "error": None,
    }


@pytest.fixture()
def temp_out():
    """A writable temp directory; mode 0o755 avoids the Windows 0o700 quirk."""
    base = Path(tempfile.gettempdir()) / f"audit-v2-{uuid.uuid4().hex}"
    base.mkdir(mode=0o755)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_v2_report_records_defect_class_and_validates() -> None:
    report = build_report(
        **_report_kwargs(defect_class=CONTRACT["defect_class"])
    )
    assert report["defect_class"] == "null-pointer-dereference"
    schema = json.loads(
        (ROOT / "schemas" / "AuditReportV1.schema.json").read_text(encoding="utf-8")
    )
    schema["properties"]["defect_class"] = {"type": "string"}
    jsonschema.validate(report, schema)


def test_v1_report_is_unchanged() -> None:
    report = build_report(**_report_kwargs())
    assert set(report) == V1_REPORT_KEYS
    assert "defect_class" not in report
    schema = json.loads(
        (ROOT / "schemas" / "AuditReportV1.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(report, schema)


def test_v2_report_rejects_a_non_class_defect_class() -> None:
    with pytest.raises(jsonschema.ValidationError):
        build_report(**_report_kwargs(defect_class="Null Pointer"))


def test_rubric_is_class_neutral() -> None:
    text = " ".join(item["criterion"] for item in RUBRIC).lower()
    assert "strcpy" not in text
    assert "capacity" not in text


def test_run_audit_forwards_v2_inputs_to_every_run() -> None:
    finding = {"schema_version": 2, "defect_class": CONTRACT["defect_class"]}
    with mock.patch(
        "pipeline.audit.harness.run_plan", return_value=_fake_record()
    ) as patched:
        records = run_audit(
            CONTRACT,
            {"schema_version": 1},
            POC,
            runs=3,
            api_key="x",
            model="deepseek-chat",
            contract_sha256=CONTRACT_SHA,
            fixture_id="null-deref-01",
            finding=finding,
            plan_schema_version=2,
        )
    assert [record["run_index"] for record in records] == [1, 2, 3]
    assert patched.call_count == 3
    for call in patched.call_args_list:
        assert call.args[0] == CONTRACT
        assert call.kwargs["finding"] is finding
        assert call.kwargs["plan_schema_version"] == 2


def test_run_audit_legacy_call_forwards_no_v2_inputs() -> None:
    with mock.patch(
        "pipeline.audit.harness.run_plan", return_value=_fake_record()
    ) as patched:
        run_audit(
            LEGACY_CONTRACT,
            {"schema_version": 1},
            POC,
            runs=1,
            api_key="x",
            model="deepseek-chat",
            contract_sha256=CONTRACT_SHA,
            fixture_id="stack-overflow-01",
        )
    kwargs = patched.call_args.kwargs
    assert "finding" not in kwargs
    assert "plan_schema_version" not in kwargs


def test_v2_poc_refuses_build_material() -> None:
    with pytest.raises(ValueError, match="build-only"):
        _load_v2_poc(FIXTURE_DIR, {"poc": {"path": "build/handle.s"}})


def test_v2_poc_refuses_a_path_outside_the_fixture() -> None:
    with pytest.raises(ValueError, match="escapes"):
        _load_v2_poc(FIXTURE_DIR, {"poc": {"path": "../../contract.json"}})


def test_cli_v2_records_defect_class(temp_out, monkeypatch) -> None:
    finding_path = temp_out / "finding.json"
    finding_path.write_text(
        json.dumps({"schema_version": 2, "defect_class": CONTRACT["defect_class"]}),
        encoding="utf-8",
    )
    captured: dict = {}

    def fake_run_audit(contract, view, poc, **kwargs):
        captured.update(kwargs)
        captured["poc"] = poc
        return [_fake_record()]

    monkeypatch.setattr(audit_main, "run_audit", fake_run_audit)
    summary_out = temp_out / "summary.json"
    raw_dir = temp_out / "raw"
    rc = audit_main.main(
        [
            "--fixture-dir",
            str(FIXTURE_DIR),
            "--finding",
            str(finding_path),
            "--raw-dir",
            str(raw_dir),
            "--summary-out",
            str(summary_out),
            "--model",
            "deepseek-chat",
        ]
    )
    assert rc == 0
    summary = json.loads(summary_out.read_text(encoding="utf-8"))
    assert summary["defect_class"] == CONTRACT["defect_class"]
    assert summary["contract_sha256"] == CONTRACT_SHA
    assert captured["plan_schema_version"] == 2
    assert captured["finding"]["defect_class"] == CONTRACT["defect_class"]
    assert captured["poc"]["input"] == "A" * 64
    assert (raw_dir / "run-1.json").is_file()


def test_cli_v2_builds_a_finding_when_none_is_given(temp_out, monkeypatch) -> None:
    fake_finding = {
        "schema_version": 2,
        "defect_class": CONTRACT["defect_class"],
    }
    import pipeline.analyze.detect as detect

    monkeypatch.setattr(
        detect, "build_finding", lambda view, contract, manifest: fake_finding
    )
    captured: dict = {}

    def fake_run_audit(contract, view, poc, **kwargs):
        captured.update(kwargs)
        return [_fake_record()]

    monkeypatch.setattr(audit_main, "run_audit", fake_run_audit)
    rc = audit_main.main(
        [
            "--fixture-dir",
            str(FIXTURE_DIR),
            "--raw-dir",
            str(temp_out / "raw"),
            "--summary-out",
            str(temp_out / "summary.json"),
            "--model",
            "deepseek-chat",
        ]
    )
    assert rc == 0
    assert captured["finding"] is fake_finding
    assert captured["plan_schema_version"] == 2
