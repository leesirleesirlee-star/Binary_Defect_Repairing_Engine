"""Tests for the Gate A-E evidence map builder (module:infra, 2026-12-24)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from scripts.audit import p0_gate_a_e_evidence_map as em

ROOT = Path(__file__).resolve().parents[2]
PLAN = ROOT / "docs" / "plan" / "37-project-closeout-execution-backlog.md"
REGISTER = ROOT / "docs" / "acceptance" / "p0-8-residual-register.json"
ALLOWED = {"UNKNOWN", "PENDING", "FAIL"}
REQUIRED_GATE_FIELDS = (
    "requirements",
    "evidence",
    "status",
    "missing_items",
    "owner_decision_required",
)
REF_NUMBERS = list(range(268, 275)) + [
    284, 288, 289, 291, 292, 293, 294, 295, 296, 297, 298,
]


def _pr(number: int, **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "number": number,
        "title": f"PR {number}",
        "state": "MERGED",
        "merged": True,
        "headRefOid": f"{number:040x}",
        "baseRefName": "main",
        "statusCheckRollup": [
            {"name": "test", "conclusion": "SUCCESS", "status": "COMPLETED"},
            {"name": "modules", "conclusion": "SUCCESS", "status": "COMPLETED"},
        ],
        "reviews": [{"state": "APPROVED"}],
        "reviewDecision": "APPROVED",
    }
    base.update(overrides)
    return base


def _snapshot(prs: list[dict[str, Any]] | None = None, **extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "prs": [_pr(number) for number in REF_NUMBERS] if prs is None else prs,
    }
    data.update(extra)
    return data


def _write(tmp_path: Path, data: object, name: str = "snapshot.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _statuses(value: object) -> list[object]:
    found: list[object] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "status":
                found.append(item)
            else:
                found.extend(_statuses(item))
    elif isinstance(value, list):
        for item in value:
            found.extend(_statuses(item))
    return found


def test_gate_definitions_are_read_verbatim_from_plan() -> None:
    gates = em.parse_gates(PLAN)
    assert [gate["gate"] for gate in gates] == ["A", "B", "C", "D", "E"]
    assert [gate["title"] for gate in gates] == [
        "Stack integrated",
        "Legacy compatibility preserved",
        "One general upload/task path",
        "Production two-proof execution",
        "General-repair v1 evidence",
    ]
    assert [len(gate["requirements"]) for gate in gates] == [3, 4, 5, 5, 4]
    lines = PLAN.read_text(encoding="utf-8").splitlines()
    for gate in gates:
        assert gate["snapshot_status"].startswith("**Snapshot status")
        for requirement in gate["requirements"]:
            line = lines[requirement["source_line"] - 1]
            assert line == "- " + requirement["text"]
            assert requirement["gate"] == gate["gate"]
    by_gate = {gate["gate"]: gate for gate in gates}
    assert set(range(268, 274)).issubset(by_gate["A"]["pr_refs"])
    assert 274 in by_gate["A"]["pr_refs"]
    assert {288, 289, 292}.issubset(by_gate["B"]["pr_refs"])
    assert {284, 291, 293, 297}.issubset(by_gate["C"]["pr_refs"])
    assert {284, 294, 295, 296, 298}.issubset(by_gate["D"]["pr_refs"])
    assert {284, 294, 295}.issubset(by_gate["E"]["pr_refs"])
    all_text = [req["text"] for gate in gates for req in gate["requirements"]]
    assert not any("Pre-registered real-CVE" in text for text in all_text)


def test_default_map_without_snapshot_is_unknown_and_never_pass() -> None:
    report = em.build_gate_map()
    assert report["status"] == "UNKNOWN"
    assert report["status"] in ALLOWED
    assert report["acceptance_claims"] is False
    assert report["acceptance_writes"] is False
    assert report["status_vocabulary"] == ["UNKNOWN", "PENDING", "FAIL"]
    assert "PASS" not in report["status_vocabulary"]
    assert [gate["gate"] for gate in report["gates"]] == ["A", "B", "C", "D", "E"]
    assert [gate["status"] for gate in report["gates"]] == ["UNKNOWN"] * 5
    for gate in report["gates"]:
        for field in REQUIRED_GATE_FIELDS:
            assert field in gate, field
        assert gate["status"] in ALLOWED
    assert set(_statuses(report)).issubset(ALLOWED)
    assert len(report["requirements"]) == 21
    assert report["inputs"]["pr_snapshot_supplied"] is False
    assert "pr_snapshot_not_provided" in report["missing_items"]
    assert any("M1 formal acceptance" in item for item in report["owner_decision_required"])
    first_gate = report["gates"][0]
    assert any(
        "M1 formal acceptance" in item for item in first_gate["owner_decision_required"]
    )
    register = next(item for item in report["evidence"] if item["evidence_id"] == "P08-REGISTER")
    assert register["status"] == "PENDING"
    assert register["sha256"] == hashlib.sha256(REGISTER.read_bytes()).hexdigest()
    assert "PASS" not in {item["status"] for item in report["evidence"]}
    # read-only: inputs unchanged
    assert (ROOT / "docs" / "plan" / "37-project-closeout-execution-backlog.md").is_file()


def test_complete_ci_success_snapshot_never_becomes_pass(tmp_path: Path) -> None:
    path = _write(tmp_path, _snapshot())
    report = em.build_gate_map(pr_snapshot_path=path)
    assert report["status"] == "PENDING"
    assert report["status"] in ALLOWED
    assert report["status"] != "PASS"
    assert [gate["status"] for gate in report["gates"]] == ["PENDING"] * 5
    assert set(_statuses(report)).issubset(ALLOWED)
    assert "PASS" not in set(_statuses(report))
    assert report["inputs"]["pr_snapshot_supplied"] is True
    assert len(report["inputs"]["pr_snapshot_sha256"] or "") == 64
    assert "pr_snapshot_not_provided" not in report["missing_items"]
    assert not any("pr_not_in_snapshot" in item for item in report["missing_items"])
    pr_evidence = [item for item in report["evidence"] if item["kind"] == "pr_snapshot"]
    assert len(pr_evidence) == len(REF_NUMBERS)
    assert all(item["status"] == "PENDING" for item in pr_evidence)
    assert all(item["ci_status"] == "success" for item in pr_evidence)
    assert all(item["merged"] is True for item in pr_evidence)
    assert any("CI success and merged PRs are necessary evidence only" in item
               for item in report["owner_decision_required"])
    assert any("M1 formal acceptance" in item for item in report["owner_decision_required"])
    assert any("evidence_not_machine_verifiable" in item for item in report["missing_items"])


def test_failing_ci_evidence_becomes_fail(tmp_path: Path) -> None:
    prs = [_pr(number) for number in REF_NUMBERS]
    for pr in prs:
        if pr["number"] == 268:
            pr["statusCheckRollup"] = [
                {"name": "test", "conclusion": "FAILURE", "status": "COMPLETED"}
            ]
    path = _write(tmp_path, _snapshot(prs))
    report = em.build_gate_map(pr_snapshot_path=path)
    assert report["status"] == "FAIL"
    gates = {gate["gate"]: gate for gate in report["gates"]}
    assert gates["A"]["status"] == "FAIL"
    assert gates["B"]["status"] == "PENDING"
    evidence = {item["evidence_id"]: item for item in report["evidence"]}
    assert evidence["PR-268"]["status"] == "FAIL"
    assert evidence["PR-268"]["ci_status"] == "failure"
    assert "PASS" not in set(_statuses(report))
    assert em.main(["--pr-snapshot", str(path)]) == 1


def test_missing_snapshot_items_and_unreadable_snapshot_are_unknown(tmp_path: Path) -> None:
    prs = [_pr(number) for number in REF_NUMBERS if number != 292]
    path = _write(tmp_path, _snapshot(prs), name="missing-pr.json")
    report = em.build_gate_map(pr_snapshot_path=path)
    assert report["status"] == "UNKNOWN"
    gates = {gate["gate"]: gate for gate in report["gates"]}
    assert gates["A"]["status"] == "PENDING"
    assert gates["B"]["status"] == "UNKNOWN"
    assert "pr_not_in_snapshot:#292" in gates["B"]["missing_items"]
    b_evidence = {item["evidence_id"]: item for item in gates["B"]["evidence"]}
    assert b_evidence["PR-292"]["status"] == "UNKNOWN"
    assert set(_statuses(report)).issubset(ALLOWED)

    missing_path = tmp_path / "no-such-snapshot.json"
    report = em.build_gate_map(pr_snapshot_path=missing_path)
    assert report["status"] == "UNKNOWN"
    assert [gate["status"] for gate in report["gates"]] == ["UNKNOWN"] * 5
    assert any(
        "pr_snapshot_missing_or_unreadable" in item for item in report["missing_items"]
    )

    no_ci = _snapshot([_pr(number) for number in REF_NUMBERS])
    for pr in no_ci["prs"]:
        pr.pop("statusCheckRollup")
    ci_path = _write(tmp_path, no_ci, name="no-ci.json")
    report = em.build_gate_map(pr_snapshot_path=ci_path)
    assert report["status"] == "UNKNOWN"
    evidence = {item["evidence_id"]: item for item in report["evidence"]}
    assert evidence["PR-268"]["status"] == "UNKNOWN"
    assert evidence["PR-268"]["ci_status"] == "unknown"
    assert set(_statuses(report)).issubset(ALLOWED)


def test_missing_register_is_unknown_not_pass(tmp_path: Path) -> None:
    snapshot = _write(tmp_path, _snapshot())
    missing_register = tmp_path / "missing-register.json"
    report = em.build_gate_map(
        pr_snapshot_path=snapshot, register_path=missing_register
    )
    assert report["status"] == "UNKNOWN"
    gates = {gate["gate"]: gate for gate in report["gates"]}
    assert gates["A"]["status"] == "PENDING"
    assert gates["D"]["status"] == "UNKNOWN"
    assert gates["E"]["status"] == "UNKNOWN"
    assert "p0_8_register_missing" in report["missing_items"]
    register = next(item for item in report["evidence"] if item["evidence_id"] == "P08-REGISTER")
    assert register["status"] == "UNKNOWN"
    assert "PASS" not in set(_statuses(report))
    assert report["status"] in ALLOWED


def test_accepted_write_and_acceptance_claims_are_rejected(tmp_path: Path) -> None:
    acceptance_dir = ROOT / "docs" / "acceptance"
    before = {
        item.name: hashlib.sha256(item.read_bytes()).hexdigest()
        for item in acceptance_dir.iterdir()
        if item.is_file()
    }
    with pytest.raises(em.GateEvidenceError) as error:
        em.resolve_output_path(acceptance_dir / "written.json", ROOT)
    assert any("acceptance_write_forbidden" in item for item in error.value.problems)
    plan_path = ROOT / "docs" / "plan" / "37-project-closeout-execution-backlog.md"
    with pytest.raises(em.GateEvidenceError) as error:
        em.resolve_output_path(plan_path, ROOT)
    assert any("definitions_write_forbidden" in item for item in error.value.problems)
    assert em.resolve_output_path(tmp_path / "ok.json", ROOT) == (tmp_path / "ok.json").resolve()

    assert em.main(["--out", str(acceptance_dir / "written-by-cli.json")]) == 2
    after = {
        item.name: hashlib.sha256(item.read_bytes()).hexdigest()
        for item in acceptance_dir.iterdir()
        if item.is_file()
    }
    assert after == before
    assert not (acceptance_dir / "written-by-cli.json").exists()
    assert not (acceptance_dir / "written.json").exists()

    claimed = _write(tmp_path, _snapshot(accepted=True), name="accepted.json")
    with pytest.raises(em.GateEvidenceError) as error:
        em.build_gate_map(pr_snapshot_path=claimed)
    assert any("acceptance_claim_not_allowed" in item for item in error.value.problems)
    assert em.main(["--pr-snapshot", str(claimed)]) == 2
    out_file = tmp_path / "must-not-exist.json"
    assert em.main(["--pr-snapshot", str(claimed), "--out", str(out_file)]) == 2
    assert not out_file.exists()

    for field, value in (
        ("m1_acceptance", "ACCEPTED"),
        ("gate_status", "PASS"),
        ("acceptance_status", "APPROVED"),
    ):
        claimed_pr = _write(
            tmp_path,
            _snapshot([_pr(268, **{field: value})]),
            name=f"claimed-{field}.json",
        )
        with pytest.raises(em.GateEvidenceError):
            em.build_gate_map(pr_snapshot_path=claimed_pr)

    register = json.loads(REGISTER.read_text(encoding="utf-8"))
    accepted_register = copy.deepcopy(register)
    accepted_register["residuals"][0]["m1_acceptance"] = "ACCEPTED"
    accepted_path = _write(tmp_path, accepted_register, name="accepted-register.json")
    with pytest.raises(em.GateEvidenceError) as error:
        em.build_gate_map(register_path=accepted_path)
    assert any("acceptance_claim_not_allowed" in item for item in error.value.problems)

    claimed_register = copy.deepcopy(register)
    claimed_register["residuals"][0]["status"] = "RESOLVED"
    claimed_register["residuals"][0]["evidence_ref"] = "tests/conftest.py"
    claimed_register["residuals"][0]["last_verified_head"] = "a" * 40
    # m1_acceptance stays PENDING; a claimed m1 gate acceptance in top-level is rejected
    claimed_register["accepted_gates"] = ["A", "B", "C", "D", "E"]
    top_path = _write(tmp_path, claimed_register, name="accepted-gates.json")
    with pytest.raises(em.GateEvidenceError):
        em.build_gate_map(register_path=top_path)

    explicit_false = _write(
        tmp_path,
        _snapshot(accepted=False, m1_acceptance="PENDING"),
        name="not-accepted.json",
    )
    report = em.build_gate_map(pr_snapshot_path=explicit_false)
    assert report["status"] == "PENDING"
    assert report["acceptance_claims"] is False


def test_cli_json_md_out_and_readonly_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snapshot = _write(tmp_path, _snapshot(), name="snapshot-all.json")
    plan_before = hashlib.sha256(PLAN.read_bytes()).hexdigest()
    register_before = hashlib.sha256(REGISTER.read_bytes()).hexdigest()
    assert em.main(["--pr-snapshot", str(snapshot), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "PENDING"
    assert payload["inputs"]["pr_snapshot_ref"] == snapshot.resolve().as_posix()
    assert payload["acceptance_claims"] is False
    assert "PASS" not in set(_statuses(payload))

    assert em.main(["--pr-snapshot", str(snapshot), "--format", "md"]) == 0
    md = capsys.readouterr().out
    assert "# Gate A–E Evidence Map" in md
    assert "not acceptance" in md
    assert "Gate A — Stack integrated — PENDING" in md
    assert "PENDING" in md
    assert "owner_decision_required" in md or "Owner decision required" in md

    out_path = tmp_path / "map.json"
    assert em.main(["--pr-snapshot", str(snapshot), "--out", str(out_path)]) == 0
    assert json.loads(out_path.read_text(encoding="utf-8"))["status"] == "PENDING"
    capsys.readouterr()

    bad = tmp_path / "bad-snapshot.json"
    bad.write_text("{not json", encoding="utf-8")
    assert em.main(["--pr-snapshot", str(bad)]) == 2
    capsys.readouterr()

    assert hashlib.sha256(PLAN.read_bytes()).hexdigest() == plan_before
    assert hashlib.sha256(REGISTER.read_bytes()).hexdigest() == register_before


def test_snapshot_list_form_and_ci_string_forms_are_supported(tmp_path: Path) -> None:
    prs = []
    for number in REF_NUMBERS:
        pr = _pr(number)
        pr.pop("statusCheckRollup")
        pr["ci"] = "success"
        pr["state"] = "OPEN"
        pr["merged"] = False
        prs.append(pr)
    path = _write(tmp_path, prs, name="list-snapshot.json")
    report = em.build_gate_map(pr_snapshot_path=path)
    assert report["status"] == "PENDING"
    assert "PASS" not in set(_statuses(report))
    evidence = {item["evidence_id"]: item for item in report["evidence"]}
    assert evidence["PR-268"]["ci_status"] == "success"
    assert evidence["PR-268"]["merged"] is False
    assert evidence["PR-268"]["status"] == "PENDING"

    dict_form = {"pull_requests": {str(number): _pr(number) for number in REF_NUMBERS}}
    path2 = _write(tmp_path, dict_form, name="dict-snapshot.json")
    report2 = em.build_gate_map(pr_snapshot_path=path2)
    assert report2["status"] == "PENDING"
    assert report2["status"] in ALLOWED
    assert len([item for item in report2["evidence"] if item["kind"] == "pr_snapshot"]) == len(
        REF_NUMBERS
    )
