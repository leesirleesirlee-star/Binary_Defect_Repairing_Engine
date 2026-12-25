"""Tests for scripts/auto_repair_evolve.py (SE-05C, module:infra).

Covers: default-off byte-identical normal prompt path, A/B baseline arm always
available, explicit --evolve-experimental + operator snapshot/ledger opt-in,
provenance fields, fail-closed expired/revoked/stale/fingerprint/unapproved
snapshots, F3 unscoped/ambiguous/cross-contract/cross-binary skill scope
rejection, operator-metadata validation, CLI/fail-closed behavior and no
provider/verifier/guest/repair execution or forbidden imports.
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

import pytest

from pipeline.evolve.gate import (
    EvolveError,
    GateResult,
    apply_gate,
    evaluate_gate,
    new_ledger,
)
from pipeline.evolve.gated_repair import (
    build_gate_snapshot,
    gate_snapshot_sha256,
)
from scripts import auto_repair
from scripts import auto_repair_evolve as ae

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "auto_repair_evolve.py"
FIXTURES = ROOT / "fixtures"
BINARY = FIXTURES / "double-free-01" / "vuln.elf"
CASES = FIXTURES / "double-free-01" / "cases" / "cases.json"
SITE = "0x40128f"
TARGET = "free@plt"
BINARY_SHA = hashlib.sha256(BINARY.read_bytes()).hexdigest()
REPORT = """==2== Invalid free() / delete / delete[] / realloc()
==2==    at 0x40128F: handle
==2==  Address 0x4 is 0 bytes inside a block of size 32 free'd
"""

HELDOUT_IDS = ["h-121", "h-122", "h-125", "h-415", "h-416", "h-476", "h-134"]
CONTRACT = "c" * 64
CREATED = "2026-12-25T20:00:00Z"
NOW = "2026-12-25T23:00:00Z"
EXPIRES = "2026-12-26T00:00:00Z"


def _heldout() -> dict:
    return {
        "heldout_id": "heldout-seven",
        "cases": [{"id": case_id, "defect_class": "x"} for case_id in HELDOUT_IDS],
    }


def _results(ids: list[str], repaired: set[str]) -> dict:
    return {
        "cases": [
            {"id": case_id, "defect_class": "x", "repaired": case_id in repaired}
            for case_id in ids
        ]
    }


def _sweep() -> dict:
    return {
        "corpus_id": "sweep",
        "cases": [
            {
                "id": "sweep-125",
                "defect_class": "buffer-over-read",
                "result": "rejected",
                "input_sha256": "a" * 64,
            }
        ],
    }


def _accepted_gate() -> GateResult:
    return evaluate_gate(
        baseline=_results(HELDOUT_IDS, set(HELDOUT_IDS[:5])),
        candidate=_results(HELDOUT_IDS, set(HELDOUT_IDS)),
        heldout=_heldout(),
        sweep=_sweep(),
        mandatory=[{"id": "mandatory-1", "kind": "fail_to_pass"}],
        mandatory_results={"mandatory-1": True},
    )


def _proposal(
    specs: list[tuple[str, str]],
    *,
    contract: str = CONTRACT,
    binary: str = BINARY_SHA,
) -> dict:
    """Proposal hypotheses carry scope for current main and post-#484 gate."""
    return {
        "hypotheses": [
            {
                "id": skill_id,
                "defect_class": defect_class,
                "precondition": f"precondition {skill_id}",
                "behavior_change": f"behavior change {skill_id}",
                "contract_sha256": contract,
                "binary_sha256": binary,
            }
            for skill_id, defect_class in specs
        ],
        "routes": [],
    }


def _scope_ledger(
    ledger: dict,
    *,
    contract: str = CONTRACT,
    binary: str = BINARY_SHA,
) -> dict:
    """Attach synthetic per-skill contract/binary scope (F3 fail-closed)."""
    scoped = json.loads(json.dumps(ledger))
    for skill in scoped.get("active_skills", []):
        skill["contract_sha256"] = contract
        skill["binary_sha256"] = binary
    return scoped


def _strip_scope(ledger: dict) -> dict:
    """Build a legacy unscoped active-skill ledger from a scoped accepted one.

    A #484 apply_gate accepted call can never create unscoped active skills, so
    intentionally-unscoped fixtures copy a scoped ledger and delete both scope
    fields from its active skills.
    """
    legacy = json.loads(json.dumps(ledger))
    for skill in legacy.get("active_skills", []):
        skill.pop("contract_sha256", None)
        skill.pop("binary_sha256", None)
    return legacy


def _canonical_proposal(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _enrich_gate_provenance(ledger: dict, proposal: dict) -> dict:
    """Attach #484-shaped accepted gate provenance for #490 MR-2 validation."""
    enriched = json.loads(json.dumps(ledger))
    payload = json.loads(json.dumps(proposal))
    proposal_sha = hashlib.sha256(
        _canonical_proposal(payload).encode("utf-8")
    ).hexdigest()
    for entry in reversed(enriched.get("history", [])):
        if (
            entry.get("accepted") is not True
            or "gate" not in entry
            or "decision" in entry
        ):
            continue
        if entry.get("proposal_sha256") != proposal_sha:
            raise AssertionError("test proposal does not match accepted history hash")
        entry["payload"] = payload
        output = {"label": "approved", "reason": "critic approved"}
        source_proposal_sha = "b" * 64
        critic = {
            "authority": "critic_advisory_not_verifier",
            "fit_evidence_sha256": "5" * 64,
            "hidden_truth_included": False,
            "input_sha256": "6" * 64,
            "judge_called": True,
            "judge_id": "evolve.strict-deterministic-judge",
            "judge_version": "1",
            "mode": "production",
            "output": output,
            "output_sha256": hashlib.sha256(
                _canonical_proposal(output).encode("utf-8")
            ).hexdigest(),
            "prompt_sha256": "3" * 64,
            "proposal_id": "propose-source-1",
            "proposal_sha256": source_proposal_sha,
            "schema_version": 1,
            "sealed_visible": False,
            "verdict": {"ok": True, "reason": "critic approved", "stage": "judge"},
            "visible_inputs": ["proposal", "fit_evidence"],
        }
        critic_body = {
            k: v for k, v in critic.items() if k not in ("record_id", "output", "raw_verdict")
        }
        critic["record_id"] = hashlib.sha256(
            _canonical_proposal(critic_body).encode("utf-8")
        ).hexdigest()
        entry["critic_record"] = critic
        entry["decision"] = {
            "critic_record": critic,
            "merged_stats": {
                "hypotheses": len(payload.get("hypotheses", [])),
                "routes": len(payload.get("routes", [])),
            },
            "payload": payload,
            "source_proposal_sha256": source_proposal_sha,
            "stage": "gate",
        }
    return enriched


def _approved_ledger(
    specs: list[tuple[str, str]] | None = None,
    *,
    contract: str = CONTRACT,
    binary: str = BINARY_SHA,
) -> dict:
    specs = specs or [("skill-double-free-bypass", "double-free")]
    proposal = _proposal(specs, contract=contract, binary=binary)
    approved = apply_gate(
        new_ledger("se05c-test"),
        gate=_accepted_gate(),
        proposal=proposal,
        heldout_id="heldout-seven",
    )
    return _scope_ledger(
        _enrich_gate_provenance(approved, proposal),
        contract=contract,
        binary=binary,
    )


def _snapshot(
    ledger: dict | None = None,
    *,
    expires_at: str = EXPIRES,
    revoked: bool = False,
    defect_class: str = "double-free",
    contract: str = CONTRACT,
    binary_sha: str = BINARY_SHA,
) -> dict:
    return build_gate_snapshot(
        ledger
        if ledger is not None
        else _approved_ledger(contract=contract, binary=binary_sha),
        defect_class=defect_class,
        contract_sha256=contract,
        binary_sha256=binary_sha,
        created_at=CREATED,
        expires_at=expires_at,
        revoked=revoked,
        now=NOW,
    )


def _write_json(path: Path, document: object) -> Path:
    path.write_text(json.dumps(document, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _normal_triage_prompt(tmp_path: Path) -> dict:
    """Baseline prompt via the existing normal auto_repair triage path."""
    result = auto_repair.repair(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        capacity=None,
        site=SITE,
        target=TARGET,
        out_dir=tmp_path / "normal-triage",
        triage_only=True,
    )
    assert result["status"] == "triaged"
    return result["prompt"]


def _evolve_kwargs(tmp_path: Path, snapshot: dict | None = None) -> dict:
    snapshot_path = _write_json(
        tmp_path / "snapshot.json", snapshot if snapshot is not None else _snapshot()
    )
    return {
        "evolve_experimental": True,
        "snapshot_path": snapshot_path,
        "repair_job_id": "job-1",
        "contract_sha256": CONTRACT,
        "now": NOW,
    }


# --- default off / A/B baseline --------------------------------------------


def test_default_path_prompt_is_byte_identical_to_normal_auto_repair(
    tmp_path: Path,
) -> None:
    expected = _normal_triage_prompt(tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    result = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
    )
    assert result["status"] == "triaged"
    assert result["evolve_arm"] == "baseline"
    assert result["prompt"] == expected
    assert result["prompt_sha256"] == expected["prompt_sha256"]
    assert "evolve_injection_provenance" not in result["prompt"]
    assert result["evolve_injection_provenance"] is None
    assert result["finding"]["error_kind"] == "double-free"
    assert result["primitive"] == "bypass_call"
    assert not list(work.iterdir())


def test_baseline_arm_always_available_with_evolve_flags(tmp_path: Path) -> None:
    expected = _normal_triage_prompt(tmp_path)
    kwargs = _evolve_kwargs(tmp_path)
    kwargs.pop("snapshot_path")
    result = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        evolve_arm="baseline",
        evolve_experimental=True,
        snapshot_path=tmp_path / "does-not-exist.json",
        repair_job_id="job-1",
        contract_sha256=CONTRACT,
        binary_sha256="0" * 64,
        snapshot_expires_at=EXPIRES,
        now=NOW,
    )
    assert result["evolve_arm"] == "baseline"
    assert result["prompt"] == expected
    assert "evolve_injection_provenance" not in result["prompt"]
    assert result["evolve_injection_provenance"] is None


def test_ab_baseline_and_evolve_arms_both_available(tmp_path: Path) -> None:
    expected = _normal_triage_prompt(tmp_path)
    kwargs = _evolve_kwargs(tmp_path)
    baseline = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        evolve_arm="baseline",
        **kwargs,
    )
    assert baseline["prompt"] == expected
    assert "evolve_injection_provenance" not in baseline["prompt"]
    evolve = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        evolve_arm="evolve",
        **kwargs,
    )
    assert evolve["evolve_arm"] == "evolve"
    assert evolve["prompt"] != expected
    assert "evolve_injection_provenance" in evolve["prompt"]
    assert evolve["evolve_injection_provenance"]["skill_ids"] == [
        "skill-double-free-bypass"
    ]
    # The baseline arm remains available and unchanged after the evolve arm.
    again = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        evolve_arm="baseline",
        **kwargs,
    )
    assert again["prompt"] == expected


# --- snapshot/ledger opt-in + provenance ------------------------------------


def test_snapshot_file_injection_records_required_provenance(tmp_path: Path) -> None:
    expected = _normal_triage_prompt(tmp_path)
    snapshot = _snapshot()
    result = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        **_evolve_kwargs(tmp_path, snapshot),
    )
    assert result["evolve_arm"] == "evolve"
    prompt = result["prompt"]
    assert "behavior change skill-double-free-bypass" in prompt["user"]
    assert "attention_points" in prompt["user"]
    assert prompt["prompt_sha256"] != expected["prompt_sha256"]
    provenance = result["evolve_injection_provenance"]
    assert provenance == prompt["evolve_injection_provenance"]
    assert provenance["repair_job_id"] == "job-1"
    assert provenance["gate_revision"] == snapshot["gate_revision"]
    assert provenance["ledger_revision"] == snapshot["ledger_revision"]
    assert provenance["snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert provenance["skill_ids"] == provenance["injected_skill_ids"] == [
        "skill-double-free-bypass"
    ]
    assert provenance["prompt_sha256"] == prompt["prompt_sha256"]
    assert provenance["baseline_prompt_sha256"] == expected["prompt_sha256"]
    assert provenance["injection_applied"] is True
    assert provenance["skipped_attention_points"] == []
    participation = provenance["participation"]
    assert participation["injected_skill_ids"] == ["skill-double-free-bypass"]
    assert participation["used_skill_ids"] == []
    assert participation["unused_skill_ids"] == ["skill-double-free-bypass"]
    assert participation["successful_skill_ids"] == []
    assert participation["counted_as_success"] is False
    assert provenance["outcome"] == {
        "execution": None,
        "verdict": None,
        "cost": None,
    }


def test_raw_ledger_uses_operator_metadata_and_builds_snapshot(
    tmp_path: Path,
) -> None:
    ledger = _approved_ledger()
    ledger_path = _write_json(tmp_path / "ledger.json", ledger)
    expected_snapshot = _snapshot(ledger)
    result = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        evolve_experimental=True,
        ledger_path=ledger_path,
        repair_job_id="job-ledger",
        contract_sha256=CONTRACT,
        snapshot_expires_at=EXPIRES,
        snapshot_created_at=CREATED,
        snapshot_defect_class="double-free",
        snapshot_id="operator-snapshot-1",
        now=NOW,
    )
    assert result["evolve_arm"] == "evolve"
    provenance = result["evolve_injection_provenance"]
    assert provenance["repair_job_id"] == "job-ledger"
    assert provenance["gate_revision"] == 1
    assert provenance["ledger_revision"] == 1
    assert provenance["skill_ids"] == ["skill-double-free-bypass"]
    # Raw-ledger snapshot build uses the actual binary SHA + operator metadata;
    # snapshot_id differs from the helper default, so recompute expected hash.
    snapshot = build_gate_snapshot(
        ledger,
        defect_class="double-free",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY_SHA,
        expires_at=EXPIRES,
        created_at=CREATED,
        snapshot_id="operator-snapshot-1",
        now=NOW,
    )
    assert provenance["snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert provenance["snapshot_sha256"] != expected_snapshot["snapshot_sha256"]


def test_budget_overflow_is_skipped_and_not_injected(tmp_path: Path) -> None:
    ledger = _approved_ledger(
        [
            ("skill-a", "double-free"),
            ("skill-b", "double-free"),
        ]
    )
    snapshot_path = _write_json(tmp_path / "snapshot.json", _snapshot(ledger))
    result = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        evolve_experimental=True,
        snapshot_path=snapshot_path,
        repair_job_id="job-budget",
        contract_sha256=CONTRACT,
        now=NOW,
        max_attention_points=1,
    )
    prompt = result["prompt"]
    assert [point["skill_id"] for point in json.loads(prompt["user"])["attention_points"]] == [
        "skill-a"
    ]
    assert "behavior change skill-b" not in prompt["user"]
    skipped = prompt["evolve_skipped_attention_points"]
    assert [row["skill_id"] for row in skipped] == ["skill-b"]
    provenance = result["evolve_injection_provenance"]
    assert provenance["skipped_attention_points"] == skipped
    assert provenance["skill_ids"] == ["skill-a"]
    assert provenance["budget"]["max_attention_points"] == 1


def test_no_matching_skill_keeps_baseline_user_prompt(tmp_path: Path) -> None:
    expected = _normal_triage_prompt(tmp_path)
    ledger = _approved_ledger([("skill-overread", "buffer-over-read")])
    snapshot = build_gate_snapshot(
        ledger,
        defect_class="double-free",
        contract_sha256=CONTRACT,
        binary_sha256=BINARY_SHA,
        created_at=CREATED,
        expires_at=EXPIRES,
        now=NOW,
    )
    result = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        **_evolve_kwargs(tmp_path, snapshot),
    )
    prompt = result["prompt"]
    assert prompt["system"] == expected["system"]
    assert prompt["user"] == expected["user"]
    assert prompt["prompt_sha256"] == expected["prompt_sha256"]
    provenance = result["evolve_injection_provenance"]
    assert provenance["injection_applied"] is False
    assert provenance["skill_ids"] == []
    assert "evolve_skipped_attention_points" not in prompt


# --- explicit opt-in / config fail closed -----------------------------------


def test_explicit_experimental_opt_in_required_and_no_auto_enable(
    tmp_path: Path,
) -> None:
    snapshot_path = _write_json(tmp_path / "snapshot.json", _snapshot())
    with pytest.raises(ae.AutoRepairEvolveError, match="evolve-experimental"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            snapshot_path=snapshot_path,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            now=NOW,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="evolve-experimental"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_arm="evolve",
            snapshot_path=snapshot_path,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            now=NOW,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="requires exactly one"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            now=NOW,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="mutually exclusive"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            snapshot_path=snapshot_path,
            ledger_path=_write_json(tmp_path / "ledger.json", _approved_ledger()),
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            now=NOW,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="repair-job-id"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            snapshot_path=snapshot_path,
            contract_sha256=CONTRACT,
            now=NOW,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="contract-sha256"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            snapshot_path=snapshot_path,
            repair_job_id="job-1",
            now=NOW,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="evolve_experimental must be a bool"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental="true",  # type: ignore[arg-type]
            snapshot_path=snapshot_path,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            now=NOW,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="invalid evolve arm"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_arm="both",
        )


def test_operator_snapshot_and_ledger_input_validation(tmp_path: Path) -> None:
    snapshot = _snapshot()
    snapshot_path = _write_json(tmp_path / "snapshot.json", snapshot)
    ledger_path = _write_json(tmp_path / "ledger.json", _approved_ledger())

    with pytest.raises(ae.AutoRepairEvolveError, match="metadata flags apply only"):
        ae.load_operator_snapshot(
            snapshot_path=snapshot_path,
            ledger_path=None,
            finding={"defect_class": "double-free"},
            binary_sha256=BINARY_SHA,
            contract_sha256=CONTRACT,
            snapshot_expires_at=EXPIRES,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="exactly one"):
        ae.load_operator_snapshot(
            snapshot_path=None,
            ledger_path=None,
            finding={"defect_class": "double-free"},
            binary_sha256=BINARY_SHA,
            contract_sha256=CONTRACT,
        )
    raw_as_snapshot = _write_json(tmp_path / "raw.json", _approved_ledger())
    with pytest.raises(ae.AutoRepairEvolveError, match="gate-approved snapshot"):
        ae.load_operator_snapshot(
            snapshot_path=raw_as_snapshot,
            ledger_path=None,
            finding={"defect_class": "double-free"},
            binary_sha256=BINARY_SHA,
            contract_sha256=CONTRACT,
        )
    snapshot_as_ledger = _write_json(tmp_path / "snap.json", snapshot)
    with pytest.raises(ae.AutoRepairEvolveError, match="looks like a snapshot"):
        ae.load_operator_snapshot(
            snapshot_path=None,
            ledger_path=snapshot_as_ledger,
            finding={"defect_class": "double-free"},
            binary_sha256=BINARY_SHA,
            contract_sha256=CONTRACT,
            snapshot_expires_at=EXPIRES,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="contract-sha256"):
        ae.load_operator_snapshot(
            snapshot_path=None,
            ledger_path=ledger_path,
            finding={"defect_class": "double-free"},
            binary_sha256=BINARY_SHA,
            contract_sha256=None,
            snapshot_expires_at=EXPIRES,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="snapshot-expires-at"):
        ae.load_operator_snapshot(
            snapshot_path=None,
            ledger_path=ledger_path,
            finding={"defect_class": "double-free"},
            binary_sha256=BINARY_SHA,
            contract_sha256=CONTRACT,
        )
    with pytest.raises(ae.AutoRepairEvolveError, match="cannot read snapshot"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            snapshot_path=tmp_path / "missing.json",
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            now=NOW,
        )


# --- fail closed snapshot validation through the CLI path -------------------


def _evolve_call(tmp_path: Path, snapshot: dict, **overrides) -> dict:
    kwargs = _evolve_kwargs(tmp_path, snapshot)
    kwargs.update(overrides)
    return ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        **kwargs,
    )


def test_expired_and_revoked_snapshots_fail_closed(tmp_path: Path) -> None:
    expired = _snapshot(expires_at="2026-12-25T22:00:00Z")
    with pytest.raises(EvolveError, match="expired"):
        _evolve_call(tmp_path, expired)
    revoked = _snapshot(revoked=True)
    with pytest.raises(EvolveError, match="revoked"):
        _evolve_call(tmp_path, revoked)


def test_fingerprint_mismatches_fail_closed(tmp_path: Path) -> None:
    wrong_contract = _snapshot(contract="d" * 64)
    with pytest.raises(EvolveError, match="contract_sha256"):
        _evolve_call(tmp_path, wrong_contract)
    wrong_binary = _snapshot(binary_sha="f" * 64)
    with pytest.raises(EvolveError, match="binary_sha256"):
        _evolve_call(tmp_path, wrong_binary)
    wrong_defect = _snapshot(defect_class="buffer-over-read")
    with pytest.raises(EvolveError, match="defect_class"):
        _evolve_call(tmp_path, wrong_defect)
    with pytest.raises(ae.AutoRepairEvolveError, match="does not match the --binary"):
        _evolve_call(tmp_path, _snapshot(), binary_sha256="0" * 64)


def test_proposal_hypotheses_carry_scope_for_post_484_gate() -> None:
    hypotheses = _proposal([("skill-scope-a", "double-free")])["hypotheses"]
    assert hypotheses[0]["contract_sha256"] == CONTRACT
    assert hypotheses[0]["binary_sha256"] == BINARY_SHA
    other = _proposal(
        [("skill-scope-b", "double-free")],
        contract="d" * 64,
        binary="f" * 64,
    )["hypotheses"][0]
    assert other["contract_sha256"] == "d" * 64
    assert other["binary_sha256"] == "f" * 64
    # Accepted proposals carry scope; legacy unscoped fixtures strip scope from
    # a scoped accepted ledger so they stay meaningful under #484's gate.
    unscoped = _strip_scope(_approved_ledger([("skill-scope-a", "double-free")]))
    assert "contract_sha256" not in unscoped["active_skills"][0]
    assert "binary_sha256" not in unscoped["active_skills"][0]


def test_unscoped_ambiguous_and_cross_target_skills_fail_closed(
    tmp_path: Path,
) -> None:
    other_contract = "d" * 64
    other_binary = "f" * 64

    # F3: unscoped raw ledger skills cannot mint a snapshot for any target.
    # Built by stripping scope from a scoped accepted ledger (a #484 accepted
    # apply_gate can never create an unscoped active skill).
    unscoped = _strip_scope(_approved_ledger([("skill-unscoped", "double-free")]))
    assert "contract_sha256" not in unscoped["active_skills"][0]
    assert "binary_sha256" not in unscoped["active_skills"][0]
    with pytest.raises(EvolveError, match="missing contract_sha256 scope"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            ledger_path=_write_json(tmp_path / "unscoped-ledger.json", unscoped),
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            snapshot_expires_at=EXPIRES,
            snapshot_created_at=CREATED,
            snapshot_defect_class="double-free",
            now=NOW,
        )

    # Tampered snapshot active skills: missing/ambiguous scope fails validate.
    snapshot = _snapshot()
    tampered = json.loads(json.dumps(snapshot))
    tampered["ledger"]["active_skills"][0].pop("contract_sha256")
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="missing contract_sha256 scope"):
        _evolve_call(
            tmp_path,
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
        )
    tampered = json.loads(json.dumps(snapshot))
    tampered["ledger"]["active_skills"][0].pop("binary_sha256")
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="missing binary_sha256 scope"):
        _evolve_call(
            tmp_path,
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
        )
    tampered = json.loads(json.dumps(snapshot))
    tampered["ledger"]["active_skills"][0]["contract_fingerprint"] = other_contract
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="conflicting or ambiguous contract_sha256"):
        _evolve_call(
            tmp_path,
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
        )

    # Skills scoped for another contract/binary are rejected by raw-ledger
    # snapshot mint: #496 never mints an arbitrary-target snapshot for them.
    with pytest.raises(EvolveError, match="scope does not match snapshot target"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            ledger_path=_write_json(
                tmp_path / "other-contract-ledger.json",
                _approved_ledger(contract=other_contract),
            ),
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            snapshot_expires_at=EXPIRES,
            snapshot_created_at=CREATED,
            snapshot_defect_class="double-free",
            now=NOW,
        )
    with pytest.raises(EvolveError, match="scope does not match snapshot target"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            ledger_path=_write_json(
                tmp_path / "other-binary-ledger.json",
                _approved_ledger(binary=other_binary),
            ),
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            snapshot_expires_at=EXPIRES,
            snapshot_created_at=CREATED,
            snapshot_defect_class="double-free",
            now=NOW,
        )
    # The operator cannot retarget a target-scoped ledger by passing an
    # arbitrary --contract-sha256: the target snapshot mint rejects the scope.
    with pytest.raises(EvolveError, match="scope does not match snapshot target"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            ledger_path=_write_json(
                tmp_path / "target-ledger.json", _approved_ledger()
            ),
            repair_job_id="job-1",
            contract_sha256=other_contract,
            snapshot_expires_at=EXPIRES,
            snapshot_created_at=CREATED,
            snapshot_defect_class="double-free",
            now=NOW,
        )


def test_cross_contract_and_cross_binary_snapshots_rejected(
    tmp_path: Path,
) -> None:
    other_contract = "d" * 64
    other_binary = "f" * 64
    # Valid snapshots built for another contract/binary fail #496 target
    # validation against this target (finding defect + operator contract +
    # actual binary SHA-256); cross-contract/cross-binary never inject.
    other_contract_snapshot = _snapshot(
        _approved_ledger(contract=other_contract), contract=other_contract
    )
    with pytest.raises(EvolveError, match="contract_sha256"):
        _evolve_call(tmp_path, other_contract_snapshot)
    other_binary_snapshot = _snapshot(
        _approved_ledger(binary=other_binary), binary_sha=other_binary
    )
    with pytest.raises(EvolveError, match="binary_sha256"):
        _evolve_call(tmp_path, other_binary_snapshot)
    # Tampered snapshot whose active skill scope differs from its target fails
    # even with recomputed snapshot hash.
    tampered = json.loads(json.dumps(_snapshot()))
    tampered["ledger"]["active_skills"][0]["binary_sha256"] = other_binary
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(
        EvolveError, match="binary_sha256 scope does not match snapshot target"
    ):
        _evolve_call(
            tmp_path,
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
        )


def test_stale_revision_and_expected_sha_fail_closed(tmp_path: Path) -> None:
    snapshot = _snapshot()
    with pytest.raises(EvolveError, match="stale snapshot: ledger revision"):
        _evolve_call(tmp_path, snapshot, expected_ledger_revision=2)
    with pytest.raises(EvolveError, match="stale snapshot: gate revision"):
        _evolve_call(tmp_path, snapshot, expected_gate_revision=2)
    with pytest.raises(EvolveError, match="does not match expected"):
        _evolve_call(tmp_path, snapshot, expected_snapshot_sha256="0" * 64)
    tampered = json.loads(json.dumps(snapshot))
    tampered["ledger"]["active_skills"][0]["behavior_change"] = "tampered"
    with pytest.raises(EvolveError, match="SHA-256 mismatch"):
        _evolve_call(tmp_path, tampered)


def test_unapproved_skill_rejected_even_with_recomputed_hash(
    tmp_path: Path,
) -> None:
    snapshot = _snapshot()
    tampered = json.loads(json.dumps(snapshot))
    tampered["ledger"]["active_skills"].append(
        {
            "id": "skill-rogue",
            "defect_class": "double-free",
            "precondition": "rogue",
            "behavior_change": "rogue behavior",
            "status": "active",
            "added_revision": 1,
            "contract_sha256": CONTRACT,
            "binary_sha256": BINARY_SHA,
        }
    )
    tampered["snapshot_sha256"] = gate_snapshot_sha256(tampered)
    with pytest.raises(EvolveError, match="not gate-approved"):
        _evolve_call(
            tmp_path,
            tampered,
            expected_snapshot_sha256=tampered["snapshot_sha256"],
        )
    # Raw ledger with an unapproved active skill also fails snapshot build.
    ledger = _approved_ledger()
    ledger["active_skills"].append(
        {
            "id": "skill-rogue",
            "defect_class": "double-free",
            "precondition": "rogue",
            "behavior_change": "rogue behavior",
            "status": "active",
            "added_revision": 1,
            "contract_sha256": CONTRACT,
            "binary_sha256": BINARY_SHA,
        }
    )
    with pytest.raises(EvolveError, match="not gate-approved"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            ledger_path=_write_json(tmp_path / "bad-ledger.json", ledger),
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            snapshot_expires_at=EXPIRES,
            snapshot_defect_class="double-free",
            now=NOW,
        )


def test_created_at_future_absent_and_forged_snapshot_fail_closed(
    tmp_path: Path,
) -> None:
    snapshot = _snapshot()
    forged = json.loads(json.dumps(snapshot))
    forged["created_at"] = "2026-12-31T00:00:00Z"
    forged["expires_at"] = "2027-01-01T00:00:00Z"
    forged["snapshot_sha256"] = gate_snapshot_sha256(forged)
    with pytest.raises(EvolveError, match="created_at is in the future"):
        _evolve_call(tmp_path, forged)
    forged = json.loads(json.dumps(snapshot))
    forged.pop("created_at")
    forged["snapshot_sha256"] = gate_snapshot_sha256(forged)
    with pytest.raises(EvolveError, match="created_at is required"):
        _evolve_call(tmp_path, forged)
    # Raw-ledger mode rejects a future operator created_at.
    ledger_path = _write_json(tmp_path / "ledger.json", _approved_ledger())
    with pytest.raises(EvolveError, match="created_at is in the future"):
        ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            ledger_path=ledger_path,
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            snapshot_expires_at="2027-01-01T00:00:00Z",
            snapshot_created_at="2026-12-31T00:00:00Z",
            snapshot_defect_class="double-free",
            now=NOW,
        )
    # Raw-ledger mode without created_at uses an explicit now-derived timestamp
    # (present and <= now), so the valid operator flow still works.
    result = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
        evolve_experimental=True,
        ledger_path=ledger_path,
        repair_job_id="job-1",
        contract_sha256=CONTRACT,
        snapshot_expires_at=EXPIRES,
        snapshot_defect_class="double-free",
        now=NOW,
    )
    assert result["evolve_arm"] == "evolve"
    assert result["evolve_injection_provenance"]["skill_ids"] == [
        "skill-double-free-bypass"
    ]


def test_raw_ledger_gate_less_rejection_hidden_and_missing_fields_fail_closed(
    tmp_path: Path,
) -> None:
    base = _approved_ledger()

    def _run_raw(ledger: dict) -> dict:
        return ae.run_auto_repair_evolve(
            binary=BINARY,
            report_text=REPORT,
            cases=CASES,
            site=SITE,
            target=TARGET,
            evolve_experimental=True,
            ledger_path=_write_json(tmp_path / "raw-ledger.json", ledger),
            repair_job_id="job-1",
            contract_sha256=CONTRACT,
            snapshot_expires_at=EXPIRES,
            snapshot_created_at=CREATED,
            snapshot_defect_class="double-free",
            now=NOW,
        )

    # Gate-less accepted history fails closed.
    gate_less = json.loads(json.dumps(base))
    gate_less["history"][0].pop("gate")
    with pytest.raises(EvolveError, match="rejection|gate|record_rejection"):
        _run_raw(gate_less)
    # Hidden-truth key in top-level or active skill fails closed.
    hidden = json.loads(json.dumps(base))
    hidden["truth_defect_site"] = "0x40128f"
    with pytest.raises(EvolveError, match="hidden truth forbidden"):
        _run_raw(hidden)
    hidden = json.loads(json.dumps(base))
    hidden["active_skills"][0]["hidden_truth"] = "secret"
    with pytest.raises(EvolveError, match="hidden truth forbidden"):
        _run_raw(hidden)
    # Missing precondition / behavior_change fails closed.
    for field in ("precondition", "behavior_change"):
        missing = json.loads(json.dumps(base))
        missing["active_skills"][0].pop(field)
        with pytest.raises(EvolveError, match=field):
            _run_raw(missing)
    # A #484-shaped pre-gate record_rejection entry with a bound payload is
    # accepted; tampering its payload fails closed (proposal_sha256 binding).
    payload = {"proposal_id": "rejected-pre", "hypotheses": [], "routes": []}
    proposal_sha = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    ).hexdigest()
    ledger = json.loads(json.dumps(base))
    rejection = {
        "revision": ledger["revision"] + 1,
        "heldout_id": "heldout-seven",
        "accepted": False,
        "stage": "critic",
        "reasons": ["critic rejected"],
        "baseline_rate": None,
        "candidate_rate": None,
        "proposal_sha256": proposal_sha,
        "payload": payload,
        "critic_record": {
            "judge_id": "evolve.strict-deterministic-judge",
            "proposal_sha256": proposal_sha,
            "record_id": "a" * 64,
            "sealed_visible": False,
            "verdict": {"ok": False, "reason": "critic rejected"},
            "output": {"label": "rejected"},
        },
    }
    ledger["revision"] += 1
    ledger["history"].append(rejection)
    valid = _run_raw(ledger)
    assert valid["evolve_injection_provenance"]["skill_ids"] == [
        "skill-double-free-bypass"
    ]
    tampered = json.loads(json.dumps(ledger))
    tampered["history"][-1]["payload"]["proposal_id"] = "tampered"
    with pytest.raises(EvolveError, match="proposal_sha256 does not bind payload"):
        _run_raw(tampered)


# --- CLI + boundaries -------------------------------------------------------


def _write_report(tmp_path: Path) -> Path:
    path = tmp_path / "report.txt"
    path.write_text(REPORT, encoding="utf-8")
    return path


def test_cli_baseline_and_baseline_arm(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    expected = _normal_triage_prompt(tmp_path)
    report_path = _write_report(tmp_path)
    out_dir = tmp_path / "out"
    out_path = out_dir / "result.json"
    code = ae.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
            "--site",
            SITE,
            "--target",
            TARGET,
            "--out",
            str(out_path),
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    output = json.loads(captured.out)
    assert output["status"] == "triaged"
    assert output["evolve_arm"] == "baseline"
    assert output["prompt"] == expected
    assert "evolve_injection_provenance" not in output["prompt"]
    assert json.loads(out_path.read_text(encoding="utf-8")) == output
    assert not list(out_dir.glob("candidate*"))

    snapshot_path = _write_json(tmp_path / "snapshot.json", _snapshot())
    code = ae.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
            "--site",
            SITE,
            "--target",
            TARGET,
            "--evolve-arm",
            "baseline",
            "--evolve-experimental",
            "--snapshot",
            str(snapshot_path),
            "--repair-job-id",
            "job-1",
            "--contract-sha256",
            CONTRACT,
            "--now",
            NOW,
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    output = json.loads(captured.out)
    assert output["prompt"] == expected
    assert output["evolve_injection_provenance"] is None
    assert "evolve_injection_provenance" not in output["prompt"]


def test_cli_experimental_injection_and_provenance(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report_path = _write_report(tmp_path)
    snapshot = _snapshot()
    snapshot_path = _write_json(tmp_path / "snapshot.json", snapshot)
    code = ae.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
            "--site",
            SITE,
            "--target",
            TARGET,
            "--evolve-experimental",
            "--snapshot",
            str(snapshot_path),
            "--repair-job-id",
            "job-cli",
            "--contract-sha256",
            CONTRACT,
            "--now",
            NOW,
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    output = json.loads(captured.out)
    provenance = output["evolve_injection_provenance"]
    assert provenance["repair_job_id"] == "job-cli"
    assert provenance["snapshot_sha256"] == snapshot["snapshot_sha256"]
    assert provenance["skill_ids"] == ["skill-double-free-bypass"]
    assert provenance["prompt_sha256"] == output["prompt"]["prompt_sha256"]
    assert provenance["participation"]["unused_skill_ids"] == [
        "skill-double-free-bypass"
    ]
    assert provenance["participation"]["successful_skill_ids"] == []
    assert "behavior change skill-double-free-bypass" in output["prompt"]["user"]


def test_cli_fail_closed_errors_and_no_candidate_written(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report_path = _write_report(tmp_path)
    snapshot_path = _write_json(tmp_path / "snapshot.json", _snapshot())
    work = tmp_path / "work"
    work.mkdir()
    # Missing --evolve-experimental with a snapshot must fail closed.
    code = ae.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
            "--site",
            SITE,
            "--target",
            TARGET,
            "--snapshot",
            str(snapshot_path),
            "--repair-job-id",
            "job-1",
            "--contract-sha256",
            CONTRACT,
            "--now",
            NOW,
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    error = json.loads(captured.out)
    assert error["status"] == "error"
    assert "evolve-experimental" in error["reason"]

    expired_path = _write_json(
        tmp_path / "expired.json",
        _snapshot(expires_at="2026-12-25T22:00:00Z"),
    )
    code = ae.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
            "--site",
            SITE,
            "--target",
            TARGET,
            "--evolve-experimental",
            "--snapshot",
            str(expired_path),
            "--repair-job-id",
            "job-1",
            "--contract-sha256",
            CONTRACT,
            "--now",
            NOW,
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    assert "expired" in json.loads(captured.out)["reason"]
    assert not list(work.iterdir())
    assert not list(tmp_path.glob("candidate*"))


def test_cli_rejects_unscoped_and_cross_target_skill_scope(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report_path = _write_report(tmp_path)
    other_contract = "d" * 64
    other_snapshot = _snapshot(
        _approved_ledger(contract=other_contract), contract=other_contract
    )
    other_snapshot_path = _write_json(tmp_path / "other-target.json", other_snapshot)
    work = tmp_path / "work"
    work.mkdir()
    code = ae.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
            "--site",
            SITE,
            "--target",
            TARGET,
            "--evolve-experimental",
            "--snapshot",
            str(other_snapshot_path),
            "--repair-job-id",
            "job-1",
            "--contract-sha256",
            CONTRACT,
            "--now",
            NOW,
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    error = json.loads(captured.out)
    assert error["status"] == "error"
    assert "contract_sha256" in error["reason"]

    unscoped = _strip_scope(_approved_ledger([("skill-unscoped", "double-free")]))
    assert "contract_sha256" not in unscoped["active_skills"][0]
    unscoped_path = _write_json(tmp_path / "unscoped.json", unscoped)
    code = ae.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
            "--site",
            SITE,
            "--target",
            TARGET,
            "--evolve-experimental",
            "--ledger",
            str(unscoped_path),
            "--repair-job-id",
            "job-1",
            "--contract-sha256",
            CONTRACT,
            "--snapshot-expires-at",
            EXPIRES,
            "--snapshot-created-at",
            CREATED,
            "--snapshot-defect-class",
            "double-free",
            "--now",
            NOW,
        ]
    )
    assert code == 2
    captured = capsys.readouterr()
    error = json.loads(captured.out)
    assert error["status"] == "error"
    assert "missing contract_sha256 scope" in error["reason"]
    assert not list(work.iterdir())
    assert not list(tmp_path.glob("candidate*"))


def test_unsupported_report_returns_unsupported_without_prompt(tmp_path: Path) -> None:
    result = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text="random text without sanitizer syntax",
        cases=CASES,
    )
    assert result["status"] == "unsupported"
    assert "prompt" not in result
    assert "reason" in result
    # CLI exit code 1 for unsupported report.
    report_path = tmp_path / "bad-report.txt"
    report_path.write_text("random text without sanitizer syntax", encoding="utf-8")
    code = ae.main(
        [
            "--binary",
            str(BINARY),
            "--report",
            str(report_path),
            "--cases",
            str(CASES),
        ]
    )
    assert code == 1


def test_no_repair_patch_or_forbidden_imports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported.add(node.module)
    allowed_pipeline = {
        "pipeline.ai.prompt",
        "pipeline.analyze.view",
        "pipeline.evolve.gate",
        "pipeline.evolve.gated_repair",
    }
    allowed_scripts = {"scripts.auto_repair", "scripts.evolve_repair_bridge"}
    forbidden_prefixes = (
        "pipeline.jobs",
        "pipeline.repair",
        "pipeline.verify",
        "pipeline.analyze.detect",
        "pipeline.audit",
        "pipeline.ai.provider",
        "pipeline.guest",
        "app",
        "scripts.audit",
    )
    for name in sorted(imported):
        if name in allowed_pipeline or name in allowed_scripts:
            continue
        if name in {
            "subprocess",
            "socket",
            "urllib",
            "http",
            "requests",
            "importlib",
        }:
            pytest.fail(f"forbidden import: {name}")
        if any(name == p or name.startswith(p + ".") for p in forbidden_prefixes):
            pytest.fail(f"forbidden import: {name}")
        if name.startswith("pipeline.") or name.startswith("app"):
            pytest.fail(f"unexpected import: {name}")
    # Never call the patching repair() or direct prompt builders; no execution.
    attribute_calls = {
        node.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load)
    }
    for forbidden_attr in (
        "repair",
        "verify_cases_only",
        "call_chat",
        "call_provider",
        "run_task",
        "Popen",
        "system",
    ):
        assert forbidden_attr not in attribute_calls, forbidden_attr
    # Prove the path never calls auto_repair.repair / auto_repair.build_prompt
    # (which would write/patch), while baseline + evolve still work.

    def _forbidden(*args, **kwargs):
        raise AssertionError("repair/patch execution attempted")

    monkeypatch.setattr(auto_repair, "repair", _forbidden)
    monkeypatch.setattr(auto_repair, "build_prompt", _forbidden)
    expected_prompt = auto_repair.build_prompt  # replaced; use direct builder below
    assert expected_prompt is _forbidden
    result = ae.run_auto_repair_evolve(
        binary=BINARY,
        report_text=REPORT,
        cases=CASES,
        site=SITE,
        target=TARGET,
    )
    assert result["status"] == "triaged"
    assert "prompt" in result
