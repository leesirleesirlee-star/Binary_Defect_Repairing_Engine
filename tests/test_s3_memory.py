"""S3 experience-memory tests (host checks; no guest/network)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "benchmark" / "b-line" / "tools"
CASES = ROOT / "benchmark" / "b-line" / "cases"
EVIDENCE = ROOT / "benchmark" / "b-line" / "summary" / "2026-12-14-s2-blind"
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
    return _load("experience_memory_t", TOOLS / "experience_memory.py")


@pytest.fixture(scope="module")
def blind():
    return _load("blind_localise_s3_t", TOOLS / "blind_localise.py")


@pytest.fixture(scope="module")
def memory(memory_mod):
    return memory_mod.build_memory_from_evidence(
        evidence_dir=EVIDENCE, train_cases=TRAIN, cases_dir=CASES
    )


def _bundle(blind, case_id):
    return blind.case_bundle(CASES / case_id)


def test_default_train_and_eval_are_disjoint():
    track = _load("run_s3_experiment_t", TOOLS / "run_s3_experiment.py")
    assert set(track.DEFAULT_TRAIN) & set(track.DEFAULT_EVAL) == set()
    assert track.DEFAULT_TRAIN == TRAIN
    assert track.DEFAULT_EVAL == EVAL
    for case_id in TRAIN + EVAL:
        assert (CASES / case_id / "contract.json").is_file()


def test_memory_built_only_from_training_cases(memory, memory_mod):
    case_ids = {e["case_id"] for e in memory["episodes"]}
    assert case_ids == set(TRAIN)
    assert case_ids & set(EVAL) == set()
    assert memory["episode_count"] == 4
    by_case = {e["case_id"]: e for e in memory["episodes"]}
    # accepted episodes carry a replayable artifact + site
    for case_id in ("cwe476-null-deref-stderr-01", "juliet-cwe121-CWE129_fgets-01"):
        ep = by_case[case_id]
        assert ep["outcome"]["repair_accepted"] is True
        assert ep["accepted_strategy"]["artifact"]["schema_version"] == 1
        assert ep["accepted_strategy"]["site"]["address"]
        assert ep["accepted_strategy"]["atoms"]
    # failure episodes carry failure attribution derived from evidence
    ep122 = by_case["juliet-cwe122-c_CWE129_fgets-01"]
    assert ep122["outcome"]["repair_accepted"] is False
    assert ep122["failure"]["failure_class"] == "repair_rejected"
    assert ep122["failure"]["oracle_problem_snippet"]
    assert ep122["failure"]["lesson"]
    ep125 = by_case["juliet-cwe125-CWE129_fgets-01"]
    assert ep125["outcome"]["failure_class"] == "localisation_miss"
    assert ep125["failure"]["truth_rank"] == 3
    assert ep125["failure"]["predicted"] != ep125["failure"]["truth_address"]
    assert ep125["truth_defect_site"]["address"]
    assert (
        memory_mod.case_memory_lookup(
            memory,
            case_id="cwe476-null-deref-stderr-01",
            contract_sha256=by_case["cwe476-null-deref-stderr-01"]["contract_sha256"],
        )
        is not None
    )


def test_feature_retrieval_is_cross_case_and_excludes_held_out(memory_mod, memory, blind):
    for case_id in EVAL:
        bundle = _bundle(blind, case_id)
        retrieval = memory_mod.retrieve_for_case(
            memory,
            case_id=case_id,
            defect_class=bundle["contract"].get("defect_class"),
            cwe=bundle["contract"].get("cwe"),
            binary_sha256=bundle["contract"].get("binary_sha256"),
            target_function=(bundle["target_function"] or {}).get("name"),
            k=2,
        )
        assert retrieval["retrieved"], case_id
        # held-out case itself is never an episode nor retrieved
        assert all(r["case_id"] != case_id for r in retrieval["retrieved"])
        assert all(r["case_id"] in TRAIN for r in retrieval["retrieved"])
        assert all(r["case_id"] not in EVAL for r in retrieval["retrieved"])
        assert len(retrieval["episodes"]) == len(retrieval["retrieved"])
    # same-binary sibling (476 stderr) is the top hit for 476 argv
    argv_bundle = _bundle(blind, "cwe476-null-deref-argv-01")
    retrieval = memory_mod.retrieve_for_case(
        memory,
        case_id="cwe476-null-deref-argv-01",
        defect_class=argv_bundle["contract"].get("defect_class"),
        cwe=argv_bundle["contract"].get("cwe"),
        binary_sha256=argv_bundle["contract"].get("binary_sha256"),
        target_function=(argv_bundle["target_function"] or {}).get("name"),
        k=2,
    )
    assert retrieval["retrieved"][0]["case_id"] == "cwe476-null-deref-stderr-01"
    assert "same_binary_sha256" in retrieval["retrieved"][0]["reasons"]
    assert "same_defect_class" in retrieval["retrieved"][0]["reasons"]
    assert retrieval["retrieved"][0]["score"] == 7
    # querying a training case never retrieves itself
    stderr_bundle = _bundle(blind, "cwe476-null-deref-stderr-01")
    self_query = memory_mod.retrieve_for_case(
        memory,
        case_id="cwe476-null-deref-stderr-01",
        defect_class=stderr_bundle["contract"].get("defect_class"),
        cwe=stderr_bundle["contract"].get("cwe"),
        binary_sha256=stderr_bundle["contract"].get("binary_sha256"),
        target_function=(stderr_bundle["target_function"] or {}).get("name"),
        k=2,
    )
    assert self_query["retrieved"] == []
    assert self_query["excluded_same_case"]


def test_memory_hints_are_bounded_and_do_not_name_held_out_cases(memory_mod, memory, blind):
    bundle = _bundle(blind, "juliet-cwe125-CWE129_fscanf-01")
    retrieval = memory_mod.retrieve_for_case(
        memory,
        case_id="juliet-cwe125-CWE129_fscanf-01",
        defect_class=bundle["contract"].get("defect_class"),
        cwe=bundle["contract"].get("cwe"),
        binary_sha256=bundle["contract"].get("binary_sha256"),
        target_function=(bundle["target_function"] or {}).get("name"),
        k=2,
    )
    loc_hints = memory_mod.localiser_memory_hints(retrieval)
    rep_hints = memory_mod.repair_memory_hints(retrieval)
    assert loc_hints and rep_hints
    assert len(loc_hints) <= memory_mod.MAX_HINT_CHARS
    assert len(rep_hints) <= memory_mod.MAX_HINT_CHARS
    assert "usage_rule" in loc_hints and "usage_rule" in rep_hints
    assert "juliet-cwe125-CWE129_fgets-01" in loc_hints
    assert "localisation_miss" in loc_hints
    assert "juliet-cwe125-CWE129_fscanf-01" not in loc_hints
    assert "truth_address" in loc_hints
    assert '"relation"' in rep_hints
    # different-contract episodes are flagged so the model adapts to current contract
    argv_bundle = _bundle(blind, "cwe476-null-deref-argv-01")
    argv_retrieval = memory_mod.retrieve_for_case(
        memory,
        case_id="cwe476-null-deref-argv-01",
        defect_class=argv_bundle["contract"].get("defect_class"),
        cwe=argv_bundle["contract"].get("cwe"),
        binary_sha256=argv_bundle["contract"].get("binary_sha256"),
        target_function=(argv_bundle["target_function"] or {}).get("name"),
        k=2,
    )
    argv_hints = memory_mod.repair_memory_hints(
        argv_retrieval, current_contract_sha256="different-current-contract"
    )
    assert "DIFFERENT frozen contract" in argv_hints
    full = memory_mod.repair_memory_hints(
        argv_retrieval, current_contract_sha256=memory["episodes"][0]["contract_sha256"]
    )
    assert "accepted_strategy" in full
    assert "reject_plan" in full


def test_prompts_unchanged_without_memory_and_include_hints_with_memory(blind, memory_mod, memory):
    case_id = "juliet-cwe121-CWE129_fscanf-01"
    bundle = _bundle(blind, case_id)
    truth = json.loads((CASES / case_id / "fixture-manifest.json").read_text(encoding="utf-8"))[
        "defect_site"
    ]["address"]
    base_prompt = blind.build_localise_prompt(bundle, None)
    assert blind.build_localise_prompt(bundle, None, None) == base_prompt

    retrieval = memory_mod.retrieve_for_case(
        memory,
        case_id=case_id,
        defect_class=bundle["contract"].get("defect_class"),
        cwe=bundle["contract"].get("cwe"),
        binary_sha256=bundle["contract"].get("binary_sha256"),
        target_function=(bundle["target_function"] or {}).get("name"),
        k=2,
    )
    hints = memory_mod.localiser_memory_hints(retrieval)
    with_hints = blind.build_localise_prompt(bundle, None, hints)
    assert with_hints != base_prompt
    assert "Experience memory hints" in with_hints
    assert "juliet-cwe121-CWE129_fgets-01" in with_hints
    site = blind.repair_site(
        bundle,
        {
            "candidate_id": next(
                c["candidate_id"]
                for c in bundle["candidates"]
                if c["address"].lower() == truth.lower()
            ),
            "address": truth,
        },
    )
    repair_base = blind.build_repair_prompt(bundle, site)
    assert blind.build_repair_prompt(bundle, site, None, None) == repair_base
    repair_hints = memory_mod.repair_memory_hints(retrieval)
    repair_with = blind.build_repair_prompt(bundle, site, None, repair_hints)
    assert "Experience memory hints" in repair_with
    assert "juliet-cwe121-CWE129_fgets-01" in repair_with


def test_case_memory_requires_same_contract(memory_mod, memory):
    episode = memory["episodes"][0]
    case_id = episode["case_id"]
    assert (
        memory_mod.case_memory_lookup(
            memory, case_id=case_id, contract_sha256=episode["contract_sha256"]
        )
        is episode
    )
    assert memory_mod.case_memory_lookup(memory, case_id=case_id, contract_sha256="0" * 64) is None
    # held-out / failure episodes never provide case memory
    for case_id in EVAL:
        assert (
            memory_mod.case_memory_lookup(
                memory, case_id=case_id, contract_sha256=episode["contract_sha256"]
            )
            is None
        )
    failed = next(e for e in memory["episodes"] if not e["outcome"]["repair_accepted"])
    assert (
        memory_mod.case_memory_lookup(
            memory, case_id=failed["case_id"], contract_sha256=failed["contract_sha256"]
        )
        is None
    )


def _write_arm(root: Path, rows, repair_rows, attempts_by_case):
    root.mkdir(parents=True, exist_ok=True)
    summary = {
        "localisation": {"cases": rows},
        "repair": {"cases": repair_rows},
    }
    (root / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    for row, attempts in zip(repair_rows, attempts_by_case, strict=True):
        case_dir = root / "cases" / row["case_id"]
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / "repair-result.json").write_text(
            json.dumps({"attempts": attempts}), encoding="utf-8"
        )


def test_compare_arms_reports_delta_p_transfer_and_negative_transfer(memory_mod, tmp_path):
    baseline = tmp_path / "baseline"
    memory_arm = tmp_path / "memory"
    # case A: baseline miss/rejected -> memory hit/verified (gain, changed top1)
    # case B: baseline hit/verified -> memory hit/rejected (negative transfer)
    # case C: unchanged miss
    b_locs = [
        {
            "case_id": "A",
            "predicted": ["0x1"],
            "top1_hit": False,
            "top3_hit": True,
            "truth_rank": 2,
            "tokens": 100,
        },
        {
            "case_id": "B",
            "predicted": ["0x2"],
            "top1_hit": True,
            "top3_hit": True,
            "truth_rank": 1,
            "tokens": 100,
        },
        {
            "case_id": "C",
            "predicted": ["0x3"],
            "top1_hit": False,
            "top3_hit": False,
            "truth_rank": None,
            "tokens": 100,
        },
    ]
    m_locs = [
        {
            "case_id": "A",
            "predicted": ["0x1t"],
            "top1_hit": True,
            "top3_hit": True,
            "truth_rank": 1,
            "tokens": 80,
        },
        {
            "case_id": "B",
            "predicted": ["0x2"],
            "top1_hit": True,
            "top3_hit": True,
            "truth_rank": 1,
            "tokens": 90,
        },
        {
            "case_id": "C",
            "predicted": ["0x3"],
            "top1_hit": False,
            "top3_hit": False,
            "truth_rank": None,
            "tokens": 70,
        },
    ]
    b_rep = [
        {"case_id": "A", "accepted": False, "failure_class": "repair_rejected", "tokens": 300},
        {"case_id": "B", "accepted": True, "failure_class": "verified", "tokens": 300},
        {"case_id": "C", "accepted": False, "failure_class": "localisation_miss", "tokens": 200},
    ]
    m_rep = [
        {"case_id": "A", "accepted": True, "failure_class": "verified", "tokens": 200},
        {"case_id": "B", "accepted": False, "failure_class": "repair_rejected", "tokens": 200},
        {"case_id": "C", "accepted": False, "failure_class": "localisation_miss", "tokens": 150},
    ]
    # attempts: some never reach the guest (schema/engine rejections) and must
    # not be counted as guest verifications. Legacy records carry a verdict but
    # no guest_executed flag; new records carry guest_executed explicitly.
    base_attempts = [
        # A: attempt 1 engine-rejected (no guest), attempt 2 reached guest
        [
            {"attempt": 1, "valid": False, "error": "engine rejected", "guest_executed": False},
            {"attempt": 2, "verdict": "rejected", "guest_executed": True},
        ],
        [{"attempt": 1, "verdict": "rejected"}],
        [{"attempt": 1, "verdict": "rejected"}],
    ]
    mem_attempts = [
        [{"attempt": 1, "verdict": "verified"}],
        # B: schema-rejected attempt (no guest) + guest attempt
        [
            {"attempt": 1, "valid": False, "error": "schema", "guest_executed": False},
            {"attempt": 2, "verdict": "rejected", "guest_executed": True},
        ],
        # C: guest attempt + engine-rejected attempt (no guest)
        [
            {"attempt": 1, "verdict": "rejected", "guest_executed": True},
            {"attempt": 2, "valid": False, "error": "engine rejected", "guest_executed": False},
        ],
    ]
    _write_arm(baseline, b_locs, b_rep, base_attempts)
    _write_arm(memory_arm, m_locs, m_rep, mem_attempts)
    # legacy vs explicit guest counting
    assert memory_mod.attempt_guest_executed({"attempt": 1}) is False
    assert memory_mod.attempt_guest_executed({"verdict": None}) is False
    assert memory_mod.attempt_guest_executed({"verdict": "rejected"}) is True
    assert memory_mod.attempt_guest_executed({"guest_executed": True}) is True
    assert (
        memory_mod.attempt_guest_executed({"guest_executed": False, "verdict": "verified"}) is False
    )
    cmp = memory_mod.compare_arms(baseline, memory_arm)
    assert cmp["delta"]["localisation_top1_hits"] == 1
    assert cmp["delta"]["repair_accepted"] == 0
    assert cmp["delta"]["tokens_total"] == (80 + 90 + 70 + 200 + 200 + 150) - (
        100 + 100 + 100 + 300 + 300 + 200
    )
    # attempts and guest verifications are separate metrics
    assert cmp["baseline"]["repair_attempts"] == 4
    assert cmp["baseline"]["guest_verifications"] == 3
    assert cmp["memory"]["repair_attempts"] == 5
    assert cmp["memory"]["guest_verifications"] == 3
    assert cmp["delta"]["guest_verifications"] == 0
    assert cmp["per_case"]["A"]["baseline"]["repair_attempts"] == 2
    assert cmp["per_case"]["A"]["baseline"]["guest_verifications"] == 1
    assert cmp["per_case"]["A"]["memory"]["guest_verifications"] == 1
    assert cmp["per_case"]["C"]["memory"]["repair_attempts"] == 2
    assert cmp["per_case"]["C"]["memory"]["guest_verifications"] == 1
    assert cmp["transfer"]["changed_top1_cases"] == ["A"]
    assert cmp["transfer"]["top1_gained_cases"] == ["A"]
    assert cmp["transfer"]["repair_gained_cases"] == ["A"]
    assert cmp["transfer"]["repair_lost_cases"] == ["B"]
    assert cmp["transfer"]["negative_transfer_cases"] == ["B"]


def test_memory_episodes_record_guest_and_ai_counts(memory):
    by_case = {e["case_id"]: e for e in memory["episodes"]}
    stderr = by_case["cwe476-null-deref-stderr-01"]
    assert stderr["guest_verifications"] == 1
    assert stderr["ai_calls"]["total"] == 2  # 1 localisation + 1 repair authoring
    for episode in memory["episodes"]:
        assert episode["guest_verifications"] <= episode["ai_calls"]["repair"]


def test_memory_snapshot_validation_rejects_holdout_and_malformed(memory_mod, memory):
    eval_cases = list(EVAL)
    memory_mod.validate_memory_snapshot(memory, eval_cases)  # valid snapshot passes

    def clone():
        return json.loads(json.dumps(memory))

    # 1) held-out episode injected and listed as training case -> train/eval overlap
    bad = clone()
    argv = {
        "episode_id": "cwe476-null-deref-argv-01--injected--verified",
        "case_id": "cwe476-null-deref-argv-01",
        "outcome": {"repair_accepted": True},
    }
    bad["episodes"].append(argv)
    bad["train_cases"].append("cwe476-null-deref-argv-01")
    bad["episode_count"] = len(bad["episodes"])
    with pytest.raises(ValueError, match="overlap"):
        memory_mod.validate_memory_snapshot(bad, eval_cases)

    # 2) held-out episode without train_cases entry -> unknown case id
    bad = clone()
    bad["episodes"].append(
        {
            "episode_id": "heldout--injected--verified",
            "case_id": "juliet-cwe121-CWE129_fscanf-01",
            "outcome": {"repair_accepted": True},
        }
    )
    bad["episode_count"] = len(bad["episodes"])
    with pytest.raises(ValueError, match="not in train_cases|held-out"):
        memory_mod.validate_memory_snapshot(bad, eval_cases)

    # 3) train_cases overlap evaluation even without an episode for it
    bad = clone()
    bad["train_cases"].append("juliet-cwe125-CWE129_fscanf-01")
    bad["episodes"].append(
        {
            "episode_id": "heldout--extra--verified",
            "case_id": "juliet-cwe125-CWE129_fscanf-01",
            "outcome": {"repair_accepted": True},
        }
    )
    bad["episode_count"] = len(bad["episodes"])
    with pytest.raises(ValueError, match="overlap"):
        memory_mod.validate_memory_snapshot(bad, eval_cases)

    # 4) duplicate episode case id
    bad = clone()
    bad["episodes"].append(dict(bad["episodes"][0]))
    bad["episode_count"] = len(bad["episodes"])
    with pytest.raises(ValueError, match="duplicate"):
        memory_mod.validate_memory_snapshot(bad, eval_cases)

    # 5) episode case id not in train_cases
    bad = clone()
    bad["episodes"][0]["case_id"] = "some-unknown-case"
    with pytest.raises(ValueError, match="not in train_cases"):
        memory_mod.validate_memory_snapshot(bad, eval_cases)

    # 6) train case without an episode (inconsistent metadata)
    bad = clone()
    removed = bad["episodes"].pop()
    bad["episode_count"] = len(bad["episodes"])
    with pytest.raises(ValueError, match="without an episode"):
        memory_mod.validate_memory_snapshot(bad, eval_cases)
    assert removed["case_id"]

    # 7) episode_count mismatch / wrong kind / empty episodes
    bad = clone()
    bad["episode_count"] = 99
    with pytest.raises(ValueError, match="episode_count"):
        memory_mod.validate_memory_snapshot(bad, eval_cases)
    bad = clone()
    bad["kind"] = "other"
    with pytest.raises(ValueError, match="kind"):
        memory_mod.validate_memory_snapshot(bad, eval_cases)
    bad = clone()
    bad["episodes"] = []
    bad["episode_count"] = 0
    with pytest.raises(ValueError, match="non-empty"):
        memory_mod.validate_memory_snapshot(bad, eval_cases)

    # 8) the runner must call the snapshot validator (fail closed at load time)
    runner_src = (TOOLS / "run_blind_track.py").read_text(encoding="utf-8")
    assert "validate_memory_snapshot(memory_doc, cases)" in runner_src
    s3_src = (TOOLS / "run_s3_experiment.py").read_text(encoding="utf-8")
    assert "validate_memory_snapshot(memory, eval_cases)" in s3_src
