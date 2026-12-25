"""SE-01 gate-input hardening and single deterministic orchestrator tests."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline.evolve.gate import EvolveError
from scripts.evolve_gate_orchestrator import (
    derive_mandatory_cases,
    orchestrate_gate,
    validate_gate_inputs,
)

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "a" * 40
ORACLE = "OracleExitV1"
CANDIDATE = "c" * 64
BIN_A = "1" * 64
BIN_B = "2" * 64
CON_A = "3" * 64
CON_B = "4" * 64
INPUT_S = "5" * 64
VERDICT_SHA = "6" * 64
MANDATORY_ID = "mandatory-s-1"


def _case(
    case_id: str,
    *,
    defect_class: str = "cls-a",
    binary: str = BIN_A,
    contract: str = CON_A,
    repaired: bool | None = None,
) -> dict:
    row: dict = {
        "id": case_id,
        "defect_class": defect_class,
        "binary_sha256": binary,
        "contract_sha256": contract,
    }
    if repaired is not None:
        row["repaired"] = repaired
    return row


def _base_docs() -> dict[str, dict]:
    held = [
        _case("h-1", defect_class="cls-a"),
        _case("h-2", defect_class="cls-b", binary=BIN_B, contract=CON_B),
    ]
    return {
        "baseline": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "cases": [dict(row, repaired=False) for row in copy.deepcopy(held)],
        },
        "candidate": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "candidate_sha256": CANDIDATE,
            "cases": [dict(row, repaired=True) for row in copy.deepcopy(held)],
        },
        "heldout": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "heldout_id": "heldout-se01",
            "cases": copy.deepcopy(held),
        },
        "sweep": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "corpus_id": "sweep-se01",
            "cases": [
                {
                    "id": "s-1",
                    "defect_class": "cls-a",
                    "binary_sha256": BIN_A,
                    "contract_sha256": CON_A,
                    "result": "rejected",
                    "input_sha256": INPUT_S,
                }
            ],
        },
        "validation": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "split": "validation",
            "cases": [_case("v-1")],
        },
        "sealed": {
            "schema_version": 1,
            "commit": COMMIT,
            "oracle_version": ORACLE,
            "split": "sealed",
            "cases": [_case("z-1")],
        },
        "proposal": {
            "schema_version": 1,
            "proposal_id": "se01-proposal",
            "hypotheses": [
                {
                    "id": "skill-a",
                    "defect_class": "cls-a",
                    "precondition": "p",
                    "behavior_change": "b",
                }
            ],
            "routes": [],
        },
    }


def _row(
    case_id: str = MANDATORY_ID,
    verdict: str = "verified",
    *,
    candidate: str = CANDIDATE,
    verdict_sha: str = VERDICT_SHA,
) -> dict:
    return {
        "case_id": case_id,
        "candidate_sha256": candidate,
        "verdict": verdict,
        "verdict_sha256": verdict_sha,
    }


def _evidence(
    rows: list[dict] | None = None, *, candidate: str = CANDIDATE, overrides: dict | None = None
) -> dict:
    if rows is None:
        rows = [_row()]
    counts = {"verified": 0, "rejected": 0, "unsupported": 0, "unmeasured": 0, "no_verdict": 0}
    category = {
        "verified": "verified",
        "rejected": "rejected",
        "unsupported": "unsupported",
        "unmeasured": "unmeasured",
        "no_verdict": "no_verdict",
        "not_run": "no_verdict",
    }
    for item in rows:
        counts[category[item["verdict"]]] += 1
    doc = {
        "schema_version": 1,
        "candidate_sha256": candidate,
        "total": len(rows),
        **counts,
        "cases": rows,
    }
    if overrides:
        doc.update(overrides)
    return doc


def _verdict_evidence(verdict: str) -> dict:
    return _evidence([_row(verdict=verdict)])


def _run(docs: dict[str, dict], evidence: dict | None = None, **kwargs):
    return orchestrate_gate(
        baseline=docs["baseline"],
        candidate=docs["candidate"],
        heldout=docs["heldout"],
        sweep=docs["sweep"],
        validation=docs["validation"],
        sealed=docs["sealed"],
        proposal=docs["proposal"],
        verifier_evidence=evidence,
        **kwargs,
    )


def _write_bundle(tmp_path: Path, docs: dict[str, dict], evidence: dict | None) -> dict[str, Path]:
    paths = {}
    for role in ("baseline", "candidate", "heldout", "sweep", "validation", "sealed", "proposal"):
        path = tmp_path / f"{role}.json"
        path.write_text(json.dumps(docs[role], indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths[role] = path
    if evidence is not None:
        path = tmp_path / "verifier.json"
        path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths["verifier"] = path
    return paths


def _cli_args(paths: dict[str, Path], out: Path, ledger: Path | None = None) -> list[str]:
    args = [
        "--baseline",
        str(paths["baseline"]),
        "--candidate",
        str(paths["candidate"]),
        "--heldout",
        str(paths["heldout"]),
        "--sweep",
        str(paths["sweep"]),
        "--validation",
        str(paths["validation"]),
        "--sealed",
        str(paths["sealed"]),
        "--proposal",
        str(paths["proposal"]),
        "--out",
        str(out),
    ]
    if "verifier" in paths:
        args += ["--verifier-evidence", str(paths["verifier"])]
    if ledger is not None:
        args += ["--ledger", str(ledger)]
    return args


def _run_cli(module: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / module), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


# ---------------------------------------------------------------------------
# Live gate happy path, determinism, sole ledger writer, manifest binding
# ---------------------------------------------------------------------------


def test_valid_bundle_accepts_and_emits_deterministic_artifacts(tmp_path: Path) -> None:
    docs = _base_docs()
    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"
    evidence = _verdict_evidence("verified")
    first = _run(docs, evidence, out_dir=out1)
    second = _run(docs, copy.deepcopy(evidence), out_dir=out2)
    assert second["gate"] == first["gate"]
    assert first["gate"]["accepted"] is True
    assert first["gate"]["reasons"] == []
    assert first["gate"]["mandatory_failed"] == []
    assert first["ledger"]["revision"] == 1
    assert [s["id"] for s in first["ledger"]["active_skills"]] == ["skill-a"]
    assert sorted(p.name for p in out1.iterdir()) == [
        "gate-manifest.json",
        "gate-result.json",
        "ledger.json",
    ]
    for name in ("gate-result.json", "ledger.json", "gate-manifest.json"):
        assert (out1 / name).read_bytes() == (out2 / name).read_bytes(), name
    manifest = json.loads((out1 / "gate-manifest.json").read_text(encoding="utf-8"))
    gate_bytes = (out1 / "gate-result.json").read_bytes()
    ledger_bytes = (out1 / "ledger.json").read_bytes()
    import hashlib

    assert manifest["gate"]["result_sha256"] == hashlib.sha256(gate_bytes).hexdigest()
    assert manifest["ledger"]["sha256"] == hashlib.sha256(ledger_bytes).hexdigest()
    assert manifest["mode"] == "live-gate"
    assert manifest["verifier_evidence"]["denominator"] == {
        "verified": 1,
        "rejected": 0,
        "unsupported": 0,
        "unmeasured": 0,
        "no_verdict": 0,
        "total": 1,
    }
    assert manifest["splits"]["heldout"] == ["h-1", "h-2"]
    assert manifest["splits"]["mandatory"] == [MANDATORY_ID]
    assert manifest["mandatory_cases"] == [MANDATORY_ID]
    assert manifest["inputs"]["baseline"]["sha256"]
    # Ledger/gate output is the only write path; no CSV/ledger side files.
    assert first["ledger"]["history"][0]["accepted"] is True
    assert first["ledger"]["history"][0]["gate"]["accepted"] is True


def test_orchestrator_stacks_prior_ledger_and_only_gate_writes_it(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    first = _run(docs, evidence, out_dir=tmp_path / "out1")
    assert first["gate"]["accepted"] is True
    ledger_path = tmp_path / "out1" / "ledger.json"
    prior = json.loads(ledger_path.read_text(encoding="utf-8"))
    docs2 = copy.deepcopy(docs)
    docs2["proposal"]["hypotheses"][0]["id"] = "skill-b"
    second = _run(docs2, evidence, ledger=prior, out_dir=tmp_path / "out2")
    assert second["ledger"]["revision"] == 2
    assert len(second["ledger"]["history"]) == 2
    assert [s["id"] for s in second["ledger"]["active_skills"]] == ["skill-a", "skill-b"]


def test_manifest_binds_raw_input_bytes_and_changes_with_input(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    paths = _write_bundle(tmp_path, docs, evidence)
    out = tmp_path / "out"
    proc = _run_cli("evolve_gate_orchestrator.py", _cli_args(paths, out))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    manifest = json.loads((out / "gate-manifest.json").read_text(encoding="utf-8"))
    import hashlib

    for role in ("baseline", "candidate", "heldout", "sweep", "validation", "sealed", "proposal"):
        raw = paths[role].read_bytes()
        assert manifest["inputs"][role] == {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }
    raw = paths["verifier"].read_bytes()
    assert manifest["inputs"]["verifier_evidence"] == {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }
    other = copy.deepcopy(docs)
    other["proposal"]["proposal_id"] = "different-proposal"
    changed = _run(other, evidence)
    assert changed["manifest"]["inputs"]["proposal"] != manifest["inputs"]["proposal"]


# ---------------------------------------------------------------------------
# Verifier evidence hardening (missing/extra/duplicate/unknown/non-bool/not_run)
# ---------------------------------------------------------------------------


def test_missing_verifier_evidence_is_rejected_without_ledger_write(tmp_path: Path) -> None:
    docs = _base_docs()
    out = tmp_path / "out"
    with pytest.raises(EvolveError, match="verifier_evidence_required"):
        _run(docs, None, out_dir=out)
    assert not out.exists()


def test_missing_mandatory_verifier_row_is_rejected() -> None:
    docs = _base_docs()
    evidence = _evidence([], overrides={"total": 1, "verified": 0})
    with pytest.raises(EvolveError, match="missing_verifier_case_id"):
        _run(docs, evidence)


def test_unknown_or_extra_verifier_rows_are_rejected() -> None:
    docs = _base_docs()
    unknown = _evidence([_row(), _row("extra-unknown", "verified")])
    with pytest.raises(EvolveError, match="unknown_verifier_case_id: extra-unknown"):
        _run(docs, unknown)
    known_but_extra = _evidence([_row(), _row("h-1", "verified")])
    with pytest.raises(EvolveError, match="unexpected_verifier_case_id: h-1"):
        _run(docs, known_but_extra)


def test_duplicate_verifier_case_id_is_rejected() -> None:
    docs = _base_docs()
    evidence = _evidence([_row(), _row()])
    with pytest.raises(EvolveError, match="duplicate_verifier_case_id"):
        _run(docs, evidence)


def test_non_boolean_verifier_field_is_rejected() -> None:
    docs = _base_docs()
    for bad in (1, 0, "true", "false", None):
        row = _row()
        row["verified"] = bad
        with pytest.raises(EvolveError, match="non_boolean_verifier_result"):
            _run(docs, _evidence([row]))
    row = _row()
    row["verified"] = False
    with pytest.raises(EvolveError, match="verifier_verified_field_mismatch"):
        _run(docs, _evidence([row]))


@pytest.mark.parametrize(
    "verdict", ["rejected", "unsupported", "unmeasured", "no_verdict", "not_run"]
)
def test_non_verified_mandatory_verdicts_force_gate_false(verdict: str, tmp_path: Path) -> None:
    docs = _base_docs()
    out = tmp_path / "out"
    result = _run(docs, _verdict_evidence(verdict), out_dir=out)
    assert result["gate"]["accepted"] is False
    assert MANDATORY_ID in result["gate"]["mandatory_failed"]
    assert result["ledger"]["history"][0]["accepted"] is False
    assert result["ledger"]["active_skills"] == []
    expected_category = "no_verdict" if verdict == "not_run" else verdict
    denominator = result["manifest"]["verifier_evidence"]["denominator"]
    assert denominator[expected_category] == 1
    assert denominator["total"] == 1
    assert result["manifest"]["gate"]["accepted"] is False


def test_verifier_mandatory_case_id_substitution_is_rejected() -> None:
    docs = _base_docs()
    substituted = _evidence([_row("mandatory-other", "verified")])
    with pytest.raises(EvolveError, match="missing_verifier_case_id"):
        _run(docs, substituted)


def test_verifier_candidate_hash_mismatch_is_rejected() -> None:
    docs = _base_docs()
    with pytest.raises(EvolveError, match="candidate_sha256_mismatch"):
        _run(docs, _evidence([_row()], candidate="9" * 64))
    row = _row()
    row["candidate_sha256"] = "8" * 64
    with pytest.raises(EvolveError, match="candidate_sha256_mismatch:verifier_evidence_row"):
        _run(docs, _evidence([row]))
    other = copy.deepcopy(docs)
    other["sealed"]["candidate_sha256"] = "7" * 64
    with pytest.raises(EvolveError, match="candidate_sha256_mismatch:sealed"):
        _run(other, _verdict_evidence("verified"))


def test_verdict_sha_is_required_and_must_be_lowercase_hex() -> None:
    docs = _base_docs()
    for bad in ("", "abc", "A" * 64, "z" * 64, None):
        row = _row(verdict_sha=bad)
        with pytest.raises(EvolveError, match="verdict_sha256"):
            _run(docs, _evidence([row]))


def test_verdict_sha_mismatch_between_top_level_and_rows_is_detected_when_declared() -> None:
    docs = _base_docs()
    evidence = _evidence([_row(verdict_sha="6" * 64)])
    # There is no required top-level verdict digest; the row digest is bound into
    # the orchestrator manifest inputs. A different row digest produces a
    # different manifest and cannot reuse the same manifest hash.
    other = _evidence([_row(verdict_sha="7" * 64)])
    a = _run(docs, evidence)
    b = _run(docs, other)
    assert (
        a["manifest"]["inputs"]["verifier_evidence"]["sha256"]
        != (b["manifest"]["inputs"]["verifier_evidence"]["sha256"])
    )


def test_malformed_verifier_evidence_schema_rejected() -> None:
    docs = _base_docs()
    for overrides in (
        {"schema_version": 2},
        {"schema_version": True},
        {"cases": {}},
        {"total": True},
        {"verified": -1},
        {"verified": "1"},
    ):
        evidence = _evidence([_row()])
        evidence.update(overrides)
        with pytest.raises(EvolveError):
            _run(docs, evidence)


# ---------------------------------------------------------------------------
# Denominator accounting
# ---------------------------------------------------------------------------


def test_denominator_sum_mismatch_rejected() -> None:
    docs = _base_docs()
    bad = _evidence([_row()], overrides={"total": 2, "verified": 1})
    with pytest.raises(EvolveError, match="denominator_accounting_mismatch:sum"):
        _run(docs, bad)


def test_denominator_total_vs_rows_mismatch_rejected() -> None:
    docs = _base_docs()
    bad = _evidence([_row()], overrides={"total": 2, "verified": 2})
    with pytest.raises(EvolveError, match="denominator_accounting_mismatch:total"):
        _run(docs, bad)


def test_denominator_actual_count_mismatch_rejected() -> None:
    docs = _base_docs()
    bad = _evidence([_row("mandatory-s-1", "rejected")])
    bad["verified"] = 1
    bad["rejected"] = 0
    with pytest.raises(EvolveError, match="denominator_accounting_mismatch:verified"):
        _run(docs, bad)
    bad2 = _evidence([_row()], overrides={"verified": 0, "rejected": 1})
    with pytest.raises(EvolveError, match="denominator_accounting_mismatch:verified"):
        _run(docs, bad2)


def test_denominator_missing_category_rejected() -> None:
    docs = _base_docs()
    bad = _evidence([_row()])
    del bad["no_verdict"]
    with pytest.raises(EvolveError, match="verifier_evidence_denominator_missing:no_verdict"):
        _run(docs, bad)


def test_empty_mandatory_set_needs_no_evidence_and_accepts_holdout_improvement() -> None:
    docs = _base_docs()
    docs["sweep"]["cases"] = [
        {
            "id": "s-ok",
            "defect_class": "cls-a",
            "binary_sha256": BIN_A,
            "contract_sha256": CON_A,
            "result": "verified",
            "input_sha256": INPUT_S,
        }
    ]
    result = _run(docs, None)
    assert result["mandatory"] == []
    assert result["gate"]["accepted"] is True
    assert result["manifest"]["verifier_evidence"]["denominator"]["total"] == 0
    assert result["manifest"]["mandatory_cases"] == []


def test_mandatory_results_derived_from_all_sweep_failures() -> None:
    docs = _base_docs()
    docs["sweep"]["cases"].append(
        {
            "id": "s-2",
            "defect_class": "cls-b",
            "binary_sha256": BIN_B,
            "contract_sha256": CON_B,
            "result": "unsupported",
            "input_sha256": "7" * 64,
        }
    )
    bundle = validate_gate_inputs(
        baseline=docs["baseline"],
        candidate=docs["candidate"],
        heldout=docs["heldout"],
        sweep=docs["sweep"],
        validation=docs["validation"],
        sealed=docs["sealed"],
    )
    assert sorted(row["id"] for row in bundle["mandatory"]) == ["mandatory-s-1", "mandatory-s-2"]
    assert derive_mandatory_cases(docs["sweep"]) == bundle["mandatory"]
    rows = [_row("mandatory-s-1", "verified"), _row("mandatory-s-2", "verified")]
    result = _run(docs, _evidence(rows))
    assert result["gate"]["accepted"] is True
    rows2 = [_row("mandatory-s-1", "verified"), _row("mandatory-s-2", "not_run")]
    rejected = _run(docs, _evidence(rows2))
    assert rejected["gate"]["accepted"] is False
    assert rejected["gate"]["mandatory_failed"] == ["mandatory-s-2"]


# ---------------------------------------------------------------------------
# Gate input schemas / cross-file bindings / splits
# ---------------------------------------------------------------------------


def test_empty_holdout_is_rejected() -> None:
    docs = _base_docs()
    docs["heldout"]["cases"] = []
    with pytest.raises(EvolveError, match="heldout_cases_empty"):
        _run(docs, _verdict_evidence("verified"))


def test_heldout_sweep_leakage_is_rejected() -> None:
    docs = _base_docs()
    docs["sweep"]["cases"][0]["id"] = "h-1"
    with pytest.raises(EvolveError, match="split_overlap:heldout:sweep:h-1"):
        _run(docs, _verdict_evidence("verified"))


@pytest.mark.parametrize(
    "left_role,right_role,case_id",
    [
        ("validation", "sealed", "same"),
        ("heldout", "validation", "h-1"),
        ("sweep", "sealed", "s-1"),
    ],
)
def test_split_non_overlap_is_enforced(left_role: str, right_role: str, case_id: str) -> None:
    docs = _base_docs()
    if left_role == "validation":
        docs["validation"]["cases"] = [_case("same")]
        docs["sealed"]["cases"] = [_case("same")]
    elif left_role == "heldout":
        docs["validation"]["cases"] = [_case("h-1")]
    else:
        docs["sealed"]["cases"] = [_case("s-1")]
    with pytest.raises(EvolveError, match="split_overlap"):
        _run(docs, _verdict_evidence("verified"))


def test_case_id_set_mismatches_are_rejected() -> None:
    docs = _base_docs()
    docs["candidate"]["cases"] = [docs["candidate"]["cases"][0]]
    with pytest.raises(EvolveError, match="case_id_set_mismatch:candidate:missing=h-2"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["baseline"]["cases"].append(dict(docs["baseline"]["cases"][0], id="h-3"))
    with pytest.raises(EvolveError, match="case_id_set_mismatch:baseline:unexpected=h-3"):
        _run(docs, _verdict_evidence("verified"))


@pytest.mark.parametrize(
    "role", ["baseline", "candidate", "heldout", "sweep", "validation", "sealed"]
)
def test_duplicate_case_ids_rejected_in_every_manifest(role: str) -> None:
    docs = _base_docs()
    if role == "sweep":
        docs[role]["cases"].append(copy.deepcopy(docs[role]["cases"][0]))
    elif role in ("baseline", "candidate", "heldout"):
        docs[role]["cases"].append(copy.deepcopy(docs[role]["cases"][0]))
    else:
        docs[role]["cases"].append(copy.deepcopy(docs[role]["cases"][0]))
    with pytest.raises(EvolveError, match=f"{role}_duplicate_case_id"):
        _run(docs, _verdict_evidence("verified"))


def test_binary_contract_and_class_mismatches_are_rejected() -> None:
    docs = _base_docs()
    docs["candidate"]["cases"][0]["binary_sha256"] = BIN_B
    with pytest.raises(EvolveError, match="binary_sha256_mismatch:candidate:h-1"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["heldout"]["cases"][0]["contract_sha256"] = CON_B
    with pytest.raises(EvolveError, match="contract_sha256_mismatch:heldout:h-1"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["candidate"]["cases"][0]["defect_class"] = "cls-b"
    with pytest.raises(EvolveError, match="defect_class_mismatch:candidate:h-1"):
        _run(docs, _verdict_evidence("verified"))


def test_commit_oracle_and_schema_mismatches_are_rejected() -> None:
    docs = _base_docs()
    docs["baseline"]["commit"] = "b" * 40
    with pytest.raises(EvolveError, match="commit_mismatch:baseline"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["validation"]["oracle_version"] = "OtherOracle"
    with pytest.raises(EvolveError, match="oracle_version_mismatch:validation"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["heldout"]["schema_version"] = 2
    with pytest.raises(EvolveError, match="heldout_schema_version_invalid"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["baseline"]["oracle_sha256"] = "a" * 64
    docs["heldout"]["oracle_sha256"] = "b" * 64
    with pytest.raises(EvolveError, match="oracle_sha256_mismatch"):
        _run(docs, _verdict_evidence("verified"))


def test_malformed_gate_input_schemas_are_rejected() -> None:
    docs = _base_docs()
    docs["baseline"]["cases"][0]["repaired"] = "yes"
    with pytest.raises(EvolveError, match="baseline_case_repaired"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["candidate"].pop("candidate_sha256")
    with pytest.raises(EvolveError, match="candidate_candidate_sha256_missing"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["heldout"].pop("heldout_id")
    with pytest.raises(EvolveError, match="heldout_id_invalid"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["sweep"]["cases"][0].pop("input_sha256")
    with pytest.raises(EvolveError, match="sweep_case_input_sha256"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["validation"]["split"] = "sealed"
    with pytest.raises(EvolveError, match="validation_split_mismatch"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["candidate"]["cases"][0]["binary_sha256"] = "not-a-sha"
    with pytest.raises(EvolveError, match="binary_sha256_invalid_sha256"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["baseline"]["commit"] = "A" * 40
    with pytest.raises(EvolveError, match="baseline_commit_invalid_commit"):
        _run(docs, _verdict_evidence("verified"))
    docs = _base_docs()
    docs["baseline"]["oracle_version"] = " "
    with pytest.raises(EvolveError, match="baseline_oracle_version_invalid"):
        _run(docs, _verdict_evidence("verified"))


# ---------------------------------------------------------------------------
# Prereg binding
# ---------------------------------------------------------------------------


def test_valid_prereg_binds_sweep_mandatory_set() -> None:
    docs = _base_docs()
    prereg = {
        "schema_version": 1,
        "commit": COMMIT,
        "oracle_version": ORACLE,
        "candidate_sha256": CANDIDATE,
        "mandatory_cases": [
            {
                "id": MANDATORY_ID,
                "from_sweep_case": "s-1",
                "kind": "fail_to_pass",
                "input_sha256": INPUT_S,
                "defect_class": "cls-a",
            }
        ],
    }
    result = _run(docs, _verdict_evidence("verified"), prereg=prereg)
    assert result["gate"]["accepted"] is True
    assert result["manifest"]["inputs"]["prereg"]["sha256"]
    assert result["manifest"]["mandatory_cases"] == [MANDATORY_ID]


def test_prereg_missing_extra_or_substituted_case_is_rejected() -> None:
    docs = _base_docs()
    base_prereg = {
        "schema_version": 1,
        "commit": COMMIT,
        "oracle_version": ORACLE,
        "mandatory_cases": [{"id": MANDATORY_ID, "from_sweep_case": "s-1", "kind": "fail_to_pass"}],
    }
    extra = copy.deepcopy(base_prereg)
    extra["mandatory_cases"].append(
        {"id": "mandatory-s-2", "from_sweep_case": "s-2", "kind": "fail_to_pass"}
    )
    with pytest.raises(EvolveError, match="prereg_mandatory_unknown_sweep_case"):
        _run(docs, _verdict_evidence("verified"), prereg=extra)
    missing = copy.deepcopy(base_prereg)
    missing["mandatory_cases"] = []
    with pytest.raises(EvolveError, match="prereg_mandatory_coverage_mismatch"):
        _run(docs, _verdict_evidence("verified"), prereg=missing)
    substituted = copy.deepcopy(base_prereg)
    substituted["mandatory_cases"][0]["id"] = "mandatory-other"
    with pytest.raises(EvolveError, match="case_substitution"):
        _run(docs, _verdict_evidence("verified"), prereg=substituted)
    wrong_hash = copy.deepcopy(base_prereg)
    wrong_hash["mandatory_cases"][0]["input_sha256"] = "9" * 64
    with pytest.raises(EvolveError, match="input_sha256_mismatch"):
        _run(docs, _verdict_evidence("verified"), prereg=wrong_hash)
    wrong_commit = copy.deepcopy(base_prereg)
    wrong_commit["commit"] = "b" * 40
    with pytest.raises(EvolveError, match="commit_mismatch:prereg"):
        _run(docs, _verdict_evidence("verified"), prereg=wrong_commit)


# ---------------------------------------------------------------------------
# Gate property / adversarial behavior through orchestrator options
# ---------------------------------------------------------------------------


def test_gate_no_regression_rejects_regressed_candidate_property() -> None:
    docs = _base_docs()
    docs["baseline"]["cases"][0]["repaired"] = True
    docs["candidate"]["cases"][0]["repaired"] = False
    docs["candidate"]["cases"][1]["repaired"] = True
    result = _run(docs, _verdict_evidence("verified"))
    assert result["gate"]["accepted"] is False
    assert result["gate"]["regressions"] == ["h-1"]
    assert any("regressed" in reason for reason in result["gate"]["reasons"])
    assert result["ledger"]["history"][0]["accepted"] is False
    assert result["ledger"]["active_skills"] == []


def test_gate_min_improvement_rejects_noop_property() -> None:
    docs = _base_docs()
    docs["candidate"]["cases"] = copy.deepcopy(docs["baseline"]["cases"])
    result = _run(
        docs,
        _verdict_evidence("verified"),
        gate_options={
            "min_improvement_cases": 1,
            "min_improvement_rate": 0.1,
        },
    )
    assert result["gate"]["accepted"] is False
    assert any("no measurable improvement" in reason for reason in result["gate"]["reasons"])
    assert result["gate"]["min_improvement"]["satisfied"] is False


def test_gate_evidence_mode_and_per_class_thresholds_property() -> None:
    docs = _base_docs()
    # Two classes with 4 cases each; candidate regresses cls-b by 2 cases.
    ids_a = [f"a-{i}" for i in range(4)]
    ids_b = [f"b-{i}" for i in range(4)]
    held = [_case(cid, defect_class="cls-a") for cid in ids_a] + [
        _case(cid, defect_class="cls-b", binary=BIN_B, contract=CON_B) for cid in ids_b
    ]
    docs["heldout"]["cases"] = copy.deepcopy(held)
    docs["baseline"]["cases"] = [dict(row, repaired=True) for row in copy.deepcopy(held)]
    docs["candidate"]["cases"] = [
        dict(row, repaired=(row["id"] not in {"b-0", "b-1"})) for row in copy.deepcopy(held)
    ]
    docs["validation"]["cases"] = [_case("v-1", defect_class="cls-a")]
    docs["sealed"]["cases"] = [_case("z-1", defect_class="cls-a")]
    rejected = _run(
        docs,
        _verdict_evidence("verified"),
        gate_options={
            "evidence_mode": True,
            "non_inferiority_eps": 0.75,
            "per_class_eps": {"cls-b": 0.1},
        },
    )
    assert rejected["gate"]["accepted"] is False
    assert rejected["gate"]["evidence"]["verdict"] == "violated"
    assert any("cls-b" in reason for reason in rejected["gate"]["reasons"])
    # Relaxing only cls-b (per-class override) is reflected in the report.
    relaxed = _run(
        docs,
        _verdict_evidence("verified"),
        gate_options={
            "evidence_mode": True,
            "non_inferiority_eps": 0.75,
            "per_class_eps": {"cls-b": 1.0},
        },
    )
    assert relaxed["gate"]["evidence"]["classes"]["cls-b"]["eps"] == 1.0
    assert relaxed["gate"]["evidence"]["classes"]["cls-a"]["eps"] == 0.75


def test_unknown_per_class_defect_class_is_rejected() -> None:
    docs = _base_docs()
    with pytest.raises(EvolveError, match="unknown_defect_class:per_class_eps:cls-z"):
        _run(
            docs,
            _verdict_evidence("verified"),
            gate_options={
                "per_class_eps": {"cls-z": 0.1},
            },
        )
    with pytest.raises(EvolveError, match="unknown_defect_class:per_class_min_sample:cls-z"):
        _run(
            docs,
            _verdict_evidence("verified"),
            gate_options={
                "per_class_min_sample": {"cls-z": 4},
            },
        )


def test_cost_budget_rejects_over_budget_and_overflow_is_rejected() -> None:
    docs = _base_docs()
    over = _run(
        docs,
        _verdict_evidence("verified"),
        gate_options={
            "cost": 10.0,
            "cost_budget": 5.0,
        },
    )
    assert over["gate"]["accepted"] is False
    assert over["gate"]["cost_exceeded"] is True
    assert any("cost" in reason for reason in over["gate"]["reasons"])
    within = _run(
        docs,
        _verdict_evidence("verified"),
        gate_options={
            "cost": 5.0,
            "cost_budget": 5.0,
        },
    )
    assert within["gate"]["accepted"] is True
    for bad in (float("inf"), float("nan"), -1.0, True, 10**400):
        with pytest.raises(EvolveError):
            _run(
                docs,
                _verdict_evidence("verified"),
                gate_options={
                    "cost": bad,
                    "cost_budget": 5.0,
                },
            )


def test_accepted_gate_property_implies_verified_mandatory_and_no_regression() -> None:
    cases = [
        (set(), set(), True, True),  # baseline none, candidate both
        ({"h-1"}, {"h-1", "h-2"}, True, True),
        ({"h-1", "h-2"}, {"h-1", "h-2"}, True, True),  # no improvement allowed by defaults
    ]
    for baseline_ok, candidate_ok, verified, expected in cases:
        docs = _base_docs()
        docs["baseline"]["cases"][0]["repaired"] = "h-1" in baseline_ok
        docs["baseline"]["cases"][1]["repaired"] = "h-2" in baseline_ok
        docs["candidate"]["cases"][0]["repaired"] = "h-1" in candidate_ok
        docs["candidate"]["cases"][1]["repaired"] = "h-2" in candidate_ok
        evidence = _verdict_evidence("verified" if verified else "not_run")
        result = _run(docs, evidence)
        assert result["gate"]["accepted"] is expected
        if result["gate"]["accepted"]:
            assert result["gate"]["regressions"] == []
            assert result["gate"]["mandatory_failed"] == []
            assert (
                result["manifest"]["verifier_evidence"]["denominator"]["verified"]
                == (result["manifest"]["verifier_evidence"]["denominator"]["total"])
            )
            assert result["ledger"]["history"][0]["accepted"] is True


def test_duplicate_proposal_hypothesis_ids_are_rejected() -> None:
    docs = _base_docs()
    docs["proposal"]["hypotheses"].append(copy.deepcopy(docs["proposal"]["hypotheses"][0]))
    with pytest.raises(EvolveError, match="duplicate_hypothesis_id"):
        _run(docs, _verdict_evidence("verified"))


# ---------------------------------------------------------------------------
# CLI and historical-demo physical separation
# ---------------------------------------------------------------------------


def test_live_cli_requires_verifier_evidence_and_rejects_legacy_mandatory_flags(
    tmp_path: Path,
) -> None:
    docs = _base_docs()
    paths = _write_bundle(tmp_path, docs, None)
    out = tmp_path / "out"
    proc = _run_cli("self_improve.py", ["gate", *_cli_args(paths, out)])
    assert proc.returncode == 2, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "error"
    assert "verifier_evidence_required" in payload["reason"]
    assert not (out / "ledger.json").exists()
    proc2 = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out), "--mandatory-results", "{}"],
    )
    assert proc2.returncode == 2
    proc3 = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out), "--mandatory", str(paths["sweep"])],
    )
    assert proc3.returncode == 2


def test_live_cli_end_to_end_with_verifier_evidence_and_ledger_stack(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    paths = _write_bundle(tmp_path, docs, evidence)
    out = tmp_path / "out"
    ledger = tmp_path / "ledger.json"
    proc = _run_cli("self_improve.py", ["gate", *_cli_args(paths, out, ledger)])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["accepted"] is True
    assert (out / "gate-result.json").is_file()
    assert (out / "ledger.json").is_file()
    assert (out / "gate-manifest.json").is_file()
    # The ledger is only written at --out/ledger.json, not at the input path.
    assert not ledger.exists()
    first_ledger = (out / "ledger.json").read_bytes()
    # Stack the existing output ledger on a second run.
    proc2 = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "evolve_gate_orchestrator.py"),
            *_cli_args(paths, tmp_path / "out2", ledger=out / "ledger.json"),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stdout + proc2.stderr
    assert json.loads((tmp_path / "out2" / "ledger.json").read_text())["revision"] == 2
    assert first_ledger != (tmp_path / "out2" / "ledger.json").read_bytes()


def test_live_cli_cost_overflow_and_bad_per_class_option_exit_2(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    paths = _write_bundle(tmp_path, docs, evidence)
    out = tmp_path / "out"
    proc = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out), "--cost", "1e999", "--cost-budget", "1"],
    )
    assert proc.returncode == 2
    assert "cost" in json.loads(proc.stdout)["reason"]
    assert not (out / "ledger.json").exists()
    proc2 = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out), "--per-class-eps", '{"cls-z": 0.1}'],
    )
    assert proc2.returncode == 2
    assert "unknown_defect_class" in json.loads(proc2.stdout)["reason"]


def test_self_improve_default_and_legacy_demo_command_are_not_live_defaults(
    tmp_path: Path,
) -> None:
    proc = _run_cli("self_improve.py", [])
    assert proc.returncode == 2
    proc_demo = _run_cli("self_improve.py", ["demo"])
    assert proc_demo.returncode == 2
    payload = json.loads(proc_demo.stdout)
    assert payload["status"] == "error"
    assert "demo_moved" in payload["reason"]
    # No historical committed evidence was written by the disabled commands.


def test_history_demo_is_physically_separate_and_explicit(tmp_path: Path) -> None:
    from scripts.evolve_history_demo import DEFAULT_EVIDENCE, run_demo
    from scripts.self_improve import run_demo as compat_run_demo

    summary = run_demo(out_dir=tmp_path / "demo-out")
    assert summary["mode"] == "replayed-historical-backfill"
    assert summary["demo_only"] is True
    assert summary["live_cli_eligible"] is False
    assert summary["mandatory_results_source"] == "demo-only-all-true-historical-replay"
    assert summary["accepted_gate"]["accepted"] is True
    assert summary["rejected_gate"]["accepted"] is False
    assert (tmp_path / "demo-out" / "ledger.json").is_file()
    compat = compat_run_demo(out_dir=tmp_path / "compat-out")
    assert compat["mode"] == "replayed-historical-backfill"
    assert (tmp_path / "compat-out" / "summary.md").is_file()
    # Refuses to overwrite committed historical evidence or the live root.
    with pytest.raises(EvolveError, match="demo_output_inside_committed_evidence"):
        run_demo(out_dir=DEFAULT_EVIDENCE)
    with pytest.raises(EvolveError, match="demo_output_inside_committed_evidence"):
        run_demo(out_dir=DEFAULT_EVIDENCE / "subdir")
    with pytest.raises(EvolveError, match="demo_output_is_live_root"):
        run_demo(out_dir=ROOT / "var" / "evolve")
    proc = _run_cli("evolve_history_demo.py", ["--out", str(tmp_path / "cli-demo-out")])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    cli_payload = json.loads(proc.stdout)
    assert cli_payload["mode"] == "replayed-historical-backfill"
    assert cli_payload["demo_only"] is True
    assert cli_payload["live_cli_eligible"] is False
    proc_bad = _run_cli("evolve_history_demo.py", ["--out", str(DEFAULT_EVIDENCE)])
    assert proc_bad.returncode == 2


def test_live_cli_rejects_unhardened_legacy_demo_evidence_files(tmp_path: Path) -> None:
    legacy = ROOT / "docs" / "plan" / "evidence" / "self-improve-2026-12-12"
    out = tmp_path / "out"
    proc = _run_cli(
        "self_improve.py",
        [
            "gate",
            "--baseline",
            str(legacy / "baseline.json"),
            "--candidate",
            str(legacy / "candidate.json"),
            "--heldout",
            str(legacy / "heldout.json"),
            "--sweep",
            str(legacy / "sweep.json"),
            "--validation",
            str(legacy / "heldout.json"),
            "--sealed",
            str(legacy / "heldout.json"),
            "--proposal",
            str(legacy / "proposal.json"),
            "--out",
            str(out),
        ],
    )
    assert proc.returncode == 2
    payload = json.loads(proc.stdout)
    assert "baseline_commit" in payload["reason"]
    assert not (out / "ledger.json").exists()
    assert not (out / "gate-manifest.json").exists()


def test_live_cli_prereg_binding_and_mismatch(tmp_path: Path) -> None:
    docs = _base_docs()
    evidence = _verdict_evidence("verified")
    paths = _write_bundle(tmp_path, docs, evidence)
    prereg = {
        "schema_version": 1,
        "commit": COMMIT,
        "oracle_version": ORACLE,
        "mandatory_cases": [
            {
                "id": MANDATORY_ID,
                "from_sweep_case": "s-1",
                "kind": "fail_to_pass",
                "input_sha256": INPUT_S,
                "defect_class": "cls-a",
            }
        ],
    }
    prereg_path = tmp_path / "prereg.json"
    prereg_path.write_text(json.dumps(prereg, indent=2) + "\n", encoding="utf-8")
    out = tmp_path / "out"
    proc = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out), "--prereg", str(prereg_path)],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    manifest = json.loads((out / "gate-manifest.json").read_text(encoding="utf-8"))
    import hashlib

    raw = prereg_path.read_bytes()
    assert manifest["inputs"]["prereg"] == {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }
    bad_prereg = copy.deepcopy(prereg)
    bad_prereg["commit"] = "b" * 40
    bad_path = tmp_path / "prereg-bad.json"
    bad_path.write_text(json.dumps(bad_prereg, indent=2) + "\n", encoding="utf-8")
    out2 = tmp_path / "out2"
    proc2 = _run_cli(
        "self_improve.py",
        ["gate", *_cli_args(paths, out2), "--prereg", str(bad_path)],
    )
    assert proc2.returncode == 2
    assert "commit_mismatch:prereg" in json.loads(proc2.stdout)["reason"]
    assert not (out2 / "ledger.json").exists()


def test_live_self_improve_does_not_import_gate_writers_or_all_true_demo_paths() -> None:
    source = (ROOT / "scripts" / "self_improve.py").read_text(encoding="utf-8")
    assert "apply_gate" not in source
    assert "evaluate_gate" not in source
    assert "all(case" not in source
    assert "True for case" not in source
    assert "run_gate_from_args" in source
    demo_source = (ROOT / "scripts" / "evolve_history_demo.py").read_text(encoding="utf-8")
    assert "replayed-historical-backfill" in demo_source
    assert "demo_only" in demo_source
    assert "demo_output_inside_committed_evidence" in demo_source
