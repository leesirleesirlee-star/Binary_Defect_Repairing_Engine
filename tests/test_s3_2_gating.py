"""S3.2 memory-gating tests: similarity retrieval, hint gating, token budget."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "benchmark" / "b-line" / "tools"
CASES = ROOT / "benchmark" / "b-line" / "cases"
S2_EVIDENCE = ROOT / "benchmark" / "b-line" / "summary" / "2026-12-14-s2-blind"
S3_EVIDENCE = ROOT / "benchmark" / "b-line" / "summary" / "2026-12-14-s3-memory"
TRAIN = [
    "cwe476-null-deref-stderr-01",
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe125-CWE129_fgets-01",
]
EVAL = [
    "cwe476-null-deref-argv-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fscanf-01",
]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def memory_mod():
    return _load("experience_memory_s32", TOOLS / "experience_memory.py")


@pytest.fixture(scope="module")
def blind():
    return _load("blind_localise_s32", TOOLS / "blind_localise.py")


@pytest.fixture(scope="module")
def memory(memory_mod):
    return memory_mod.build_memory_from_evidence(
        evidence_dir=S2_EVIDENCE, train_cases=TRAIN, cases_dir=CASES)


def _retrieve(memory_mod, blind, memory, case_id):
    bundle = blind.case_bundle(CASES / case_id)
    fingerprint = memory_mod.case_fingerprint(bundle)
    retrieval = memory_mod.retrieve_for_case(
        memory, case_id=case_id,
        defect_class=bundle["contract"].get("defect_class"),
        cwe=bundle["contract"].get("cwe"),
        binary_sha256=bundle["contract"].get("binary_sha256"),
        target_function=(bundle["target_function"] or {}).get("name"),
        k=2, fingerprint=fingerprint)
    return bundle, fingerprint, retrieval


def test_episodes_carry_public_fingerprints(memory):
    assert all(e.get("fingerprint") for e in memory["episodes"])
    for episode in memory["episodes"]:
        tokens = episode["fingerprint"]["tokens"]
        assert tokens
        assert all(isinstance(t, str) and t for t in tokens)


def test_similarity_ranking_and_gate_decisions(memory_mod, blind, memory):
    # same-binary pair: similarity 1.0, base score 7, total 10
    _, argv_fp, argv_retrieval = _retrieve(memory_mod, blind, memory,
                                           "cwe476-null-deref-argv-01")
    top = argv_retrieval["retrieved"][0]
    assert top["case_id"] == "cwe476-null-deref-stderr-01"
    assert top["base_score"] == 7
    assert top["pattern_similarity"] == 1.0
    assert top["score"] == 10.0
    assert "operand_similarity=1.000" in top["reasons"]
    assert argv_fp["candidate_count"] == 20
    assert len(argv_fp["tokens"]) == 11

    by_case = {}
    for case_id in EVAL:
        _, _, retrieval = _retrieve(memory_mod, blind, memory, case_id)
        by_case[case_id] = retrieval
        top = retrieval["retrieved"][0]
        assert top["pattern_similarity"] is not None

    # cross-program pairs have high but not identical similarity
    assert by_case["juliet-cwe121-CWE129_fscanf-01"]["retrieved"][0][
        "pattern_similarity"] == pytest.approx(0.8571, abs=1e-3)
    assert by_case["juliet-cwe122-c_CWE129_fscanf-01"]["retrieved"][0][
        "pattern_similarity"] == pytest.approx(0.8571, abs=1e-3)
    assert by_case["juliet-cwe125-CWE129_fscanf-01"]["retrieved"][0][
        "pattern_similarity"] == pytest.approx(0.8333, abs=1e-3)

    # binary_only gate: only the same-binary case gets hints
    for case_id in EVAL:
        gate = memory_mod.select_hint_episodes(
            by_case[case_id], policy="binary_only")
        if case_id == "cwe476-null-deref-argv-01":
            assert gate["inject"] is True
            assert gate["reason"] == "same_binary_sha256"
            assert gate["episode_ids"] == [
                "cwe476-null-deref-stderr-01--localised--verified"]
        else:
            assert gate["inject"] is False
            assert gate["reason"] == "gated_out:no_same_binary"

    # similarity gate at 0.90 selects only the same-binary case; at 0.85 it
    # would also inject the two 0.857 cross-program hints (the ones S3.1 showed
    # did not change outcomes), and still excludes 0.833
    for case_id in EVAL:
        gate = memory_mod.select_hint_episodes(
            by_case[case_id], policy="similarity", min_similarity=0.90)
        assert gate["inject"] is (case_id == "cwe476-null-deref-argv-01")
    gated_085 = {
        case_id: memory_mod.select_hint_episodes(
            by_case[case_id], policy="similarity", min_similarity=0.85)["inject"]
        for case_id in EVAL
    }
    assert gated_085 == {
        "cwe476-null-deref-argv-01": True,
        "juliet-cwe121-CWE129_fscanf-01": True,
        "juliet-cwe122-c_CWE129_fscanf-01": True,
        "juliet-cwe125-CWE129_fscanf-01": False,
    }
    # always policy injects everything (S3.1 behaviour)
    always = memory_mod.select_hint_episodes(
        by_case["juliet-cwe125-CWE129_fscanf-01"], policy="always")
    assert always["inject"] is True and always["reason"] == "policy_always"
    # no memory / no retrieval are gated out
    assert memory_mod.select_hint_episodes(None)["inject"] is False
    assert memory_mod.select_hint_episodes({"retrieved": [], "episodes": []})[
        "inject"] is False


def test_hint_budget_keeps_valid_json_and_skips_when_impossible(
    memory_mod, blind, memory
):
    _, _, retrieval = _retrieve(memory_mod, blind, memory,
                                "cwe476-null-deref-argv-01")
    gate = memory_mod.select_hint_episodes(retrieval, policy="binary_only")
    filtered = memory_mod.filter_retrieval(retrieval, gate["episode_ids"])
    full_loc = memory_mod.localiser_memory_hints(filtered, budget_chars=3000)
    full_rep = memory_mod.repair_memory_hints(filtered, budget_chars=3000)
    assert full_loc and full_rep
    assert json.loads(full_loc)["retrieved_episodes"]
    assert json.loads(full_rep)["retrieved_episodes"]
    assert "cwe476-null-deref-argv-01" not in full_loc
    different_contract = memory_mod.repair_memory_hints(
        filtered, current_contract_sha256="different-current-contract",
        budget_chars=3000)
    assert "DIFFERENT frozen contract" in different_contract
    tight_loc = memory_mod.localiser_memory_hints(filtered, budget_chars=1500)
    assert tight_loc is not None and len(tight_loc) <= 1500
    assert json.loads(tight_loc)["retrieved_episodes"]
    assert memory_mod.localiser_memory_hints(filtered, budget_chars=600) is None
    assert memory_mod.repair_memory_hints(filtered, budget_chars=600) is None
    # gating out means no hints at all
    empty = memory_mod.filter_retrieval(retrieval, [])
    assert memory_mod.localiser_memory_hints(empty) is None
    assert memory_mod.repair_memory_hints(empty) is None


def test_runner_exposes_policy_args_and_uses_gate(blind):
    source = (TOOLS / "run_blind_track.py").read_text(encoding="utf-8")
    for marker in ("--hint-policy", "--min-similarity", "--hint-budget",
                   "select_hint_episodes", "case_fingerprint", "filter_retrieval",
                   "hint_policy"):
        assert marker in source
    s32 = (TOOLS / "run_s3_2_experiment.py").read_text(encoding="utf-8")
    for marker in ("binary_only", "min_similarity", "hint_budget",
                   "validate_memory_snapshot", "baseline_vs_gated_hints",
                   "always_hints_vs_gated_hints"):
        assert marker in s32
    track = _load("run_s3_2_experiment_t", TOOLS / "run_s3_2_experiment.py")
    assert track.DEFAULT_EVAL == EVAL


def test_s3_evidence_guest_and_attempt_metrics_are_separated(memory_mod):
    # merged S3.1 evidence must keep the corrected split (baseline 7 attempts,
    # 6 guest; memory 6 attempts, 6 guest)
    baseline = memory_mod._arm_metrics(S3_EVIDENCE / "arms" / "baseline")
    memory_arm = memory_mod._arm_metrics(S3_EVIDENCE / "arms" / "memory")
    assert baseline["repair_attempts"] == 7
    assert baseline["guest_verifications"] == 6
    assert memory_arm["repair_attempts"] == 6
    assert memory_arm["guest_verifications"] == 6
    cwe125 = "juliet-cwe125-CWE129_fscanf-01"
    assert baseline["per_case"][cwe125]["repair_attempts"] == 2
    assert baseline["per_case"][cwe125]["guest_verifications"] == 1
    assert memory_arm["per_case"][cwe125]["repair_attempts"] == 2
    assert memory_arm["per_case"][cwe125]["guest_verifications"] == 2
    cmp = memory_mod.compare_arms(
        S3_EVIDENCE / "arms" / "baseline", S3_EVIDENCE / "arms" / "memory")
    assert cmp["delta"]["guest_verifications"] == 0
    assert cmp["delta"]["repair_accepted"] == 1
    assert cmp["transfer"]["negative_transfer_cases"] == []
    summary = json.loads((S3_EVIDENCE / "s3-summary.json").read_text(
        encoding="utf-8"))
    exp = summary["experiment_a_cross_case"]
    assert exp["baseline"]["guest_verifications"] == 6
    assert exp["memory"]["guest_verifications"] == 6
    assert exp["delta"]["guest_verifications"] == 0
    assert summary["experiment_b_case_memory"]["totals"][
        "baseline_ai_calls"] == 4
    assert summary["experiment_b_case_memory"]["totals"][
        "baseline_guest_verifications"] == 2
    assert summary["experiment_b_case_memory"]["totals"][
        "memory_guest_verifications"] == 2
