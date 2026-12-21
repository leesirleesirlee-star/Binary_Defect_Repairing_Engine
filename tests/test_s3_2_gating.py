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
        evidence_dir=S2_EVIDENCE, train_cases=TRAIN, cases_dir=CASES
    )


def blind_localise_bundle(case_dir):
    blind = _load("blind_localise_s33", TOOLS / "blind_localise.py")
    return blind.case_bundle(case_dir)


def _retrieve(memory_mod, blind, memory, case_id):
    bundle = blind.case_bundle(CASES / case_id)
    fingerprint = memory_mod.case_fingerprint(bundle)
    retrieval = memory_mod.retrieve_for_case(
        memory,
        case_id=case_id,
        defect_class=bundle["contract"].get("defect_class"),
        cwe=bundle["contract"].get("cwe"),
        binary_sha256=bundle["contract"].get("binary_sha256"),
        target_function=(bundle["target_function"] or {}).get("name"),
        k=2,
        fingerprint=fingerprint,
    )
    return bundle, fingerprint, retrieval


def test_episodes_carry_public_fingerprints(memory):
    assert all(e.get("fingerprint") for e in memory["episodes"])
    for episode in memory["episodes"]:
        tokens = episode["fingerprint"]["tokens"]
        assert tokens
        assert all(isinstance(t, str) and t for t in tokens)


def test_similarity_ranking_and_gate_decisions(memory_mod, blind, memory):
    # same-binary pair: similarity 1.0, base score 7, total 10
    _, argv_fp, argv_retrieval = _retrieve(memory_mod, blind, memory, "cwe476-null-deref-argv-01")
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
        "pattern_similarity"
    ] == pytest.approx(0.8571, abs=1e-3)
    assert by_case["juliet-cwe122-c_CWE129_fscanf-01"]["retrieved"][0][
        "pattern_similarity"
    ] == pytest.approx(0.8571, abs=1e-3)
    assert by_case["juliet-cwe125-CWE129_fscanf-01"]["retrieved"][0][
        "pattern_similarity"
    ] == pytest.approx(0.8333, abs=1e-3)

    # binary_only gate: only the same-binary case gets hints
    for case_id in EVAL:
        gate = memory_mod.select_hint_episodes(by_case[case_id], policy="binary_only")
        if case_id == "cwe476-null-deref-argv-01":
            assert gate["inject"] is True
            assert gate["reason"] == "same_binary_sha256"
            assert gate["episode_ids"] == ["cwe476-null-deref-stderr-01--localised--verified"]
        else:
            assert gate["inject"] is False
            assert gate["reason"] == "gated_out:no_same_binary"

    # similarity gate at 0.90 selects only the same-binary case; at 0.85 it
    # would also inject the two 0.857 cross-program hints (the ones S3.1 showed
    # did not change outcomes), and still excludes 0.833
    for case_id in EVAL:
        gate = memory_mod.select_hint_episodes(
            by_case[case_id], policy="similarity", min_similarity=0.90
        )
        assert gate["inject"] is (case_id == "cwe476-null-deref-argv-01")
    gated_085 = {
        case_id: memory_mod.select_hint_episodes(
            by_case[case_id], policy="similarity", min_similarity=0.85
        )["inject"]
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
        by_case["juliet-cwe125-CWE129_fscanf-01"], policy="always"
    )
    assert always["inject"] is True and always["reason"] == "policy_always"
    # no memory / no retrieval are gated out
    assert memory_mod.select_hint_episodes(None)["inject"] is False
    assert memory_mod.select_hint_episodes({"retrieved": [], "episodes": []})["inject"] is False


def test_hint_budget_keeps_valid_json_and_skips_when_impossible(memory_mod, blind, memory):
    _, _, retrieval = _retrieve(memory_mod, blind, memory, "cwe476-null-deref-argv-01")
    gate = memory_mod.select_hint_episodes(retrieval, policy="binary_only")
    filtered = memory_mod.filter_retrieval(retrieval, gate["episode_ids"])
    full_loc = memory_mod.localiser_memory_hints(filtered, budget_chars=3000)
    full_rep = memory_mod.repair_memory_hints(filtered, budget_chars=3000)
    assert full_loc and full_rep
    assert json.loads(full_loc)["retrieved_episodes"]
    assert json.loads(full_rep)["retrieved_episodes"]
    assert "cwe476-null-deref-argv-01" not in full_loc
    different_contract = memory_mod.repair_memory_hints(
        filtered, current_contract_sha256="different-current-contract", budget_chars=3000
    )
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
    for marker in (
        "--hint-policy",
        "--min-similarity",
        "--hint-budget",
        "gate_policy=args.hint_policy",
        "case_fingerprint",
        "per-prompt",
        "pre_gate_topk",
        "attempt_limits",
    ):
        assert marker in source
    # the runner must not gate after truncation: no post-fetch gate call
    assert "select_hint_episodes(" not in source
    s32 = (TOOLS / "run_s3_2_experiment.py").read_text(encoding="utf-8")
    for marker in (
        "binary_only",
        "min_similarity",
        "hint_budget",
        "validate_memory_snapshot",
        "baseline_vs_gated_hints",
        "always_hints_vs_gated_hints",
        "validate_arm_manifest",
        "validate_arm_consistency",
        "run-manifest.json",
        "per-prompt",
        "gate_policy=args.hint_policy",
        "validate_reference_provenance",
        "--extra-reference",
        "reference_provenance_enforced",
    ):
        assert marker in s32
    track = _load("run_s3_2_experiment_t", TOOLS / "run_s3_2_experiment.py")
    assert track.DEFAULT_EVAL == EVAL


def test_gate_runs_before_topk_truncation(memory_mod):
    # Episode A ranks higher (same class/cwe/function + similarity 1.0) but is
    # NOT same-binary; episode B ranks lower but IS same-binary. With k=1 the
    # old post-truncation gate would see only A, exclude it, and inject nothing.
    # Gate-before-top-k must keep B and select it.
    memory = {
        "episodes": [
            {
                "episode_id": "ep-a",
                "case_id": "case-a",
                "binary_sha256": "other-binary",
                "defect_class": "X",
                "cwe": "C",
                "target_function": "f",
                "fingerprint": {"tokens": ["op:a", "op:b"]},
            },
            {
                "episode_id": "ep-b",
                "case_id": "case-b",
                "binary_sha256": "B",
                "defect_class": "X",
                "cwe": "other-cwe",
                "target_function": "other-fn",
                "fingerprint": {"tokens": ["op:z"]},
            },
        ]
    }
    query = dict(
        case_id="current",
        defect_class="X",
        cwe="C",
        binary_sha256="B",
        target_function="f",
        fingerprint={"tokens": ["op:a", "op:b"]},
        k=1,
    )
    ungated = memory_mod.retrieve_for_case(memory, **query)
    assert [r["episode_id"] for r in ungated["retrieved"]] == ["ep-a"]
    assert ungated["retrieved"][0]["score"] == 7.0
    assert ungated["retrieved"][0]["base_score"] == 4
    assert ungated["pre_gate_topk"] == ["ep-a"]
    assert ungated["gate"] is None

    gated = memory_mod.retrieve_for_case(memory, **query, gate_policy="binary_only")
    assert gated["pre_gate_topk"] == ["ep-a"]
    assert gated["eligible_total"] == 2
    assert gated["gate"]["inject"] is True
    assert gated["gate"]["reason"] == "same_binary_sha256"
    assert gated["gate"]["kept_candidates"] == 1
    assert gated["gate"]["kept_episode_ids"] == ["ep-b"]
    assert [r["episode_id"] for r in gated["retrieved"]] == ["ep-b"]
    assert gated["retrieved"][0]["score"] == 5.0

    # similarity gate filters before truncation too: A (1.0) survives, B (0.0)
    # does not; A remains the selected top-1
    sim_gated = memory_mod.retrieve_for_case(
        memory, **query, gate_policy="similarity", min_similarity=0.9
    )
    assert [r["episode_id"] for r in sim_gated["retrieved"]] == ["ep-a"]
    assert sim_gated["gate"]["inject"] is True
    assert sim_gated["gate"]["kept_candidates"] == 1

    # no same-binary candidate at all -> gated out, even though A is eligible
    none_gated = memory_mod.retrieve_for_case(
        memory, **{**query, "binary_sha256": "Z"}, gate_policy="binary_only"
    )
    assert none_gated["pre_gate_topk"] == ["ep-a"]
    assert none_gated["retrieved"] == []
    assert none_gated["gate"]["inject"] is False
    assert none_gated["gate"]["reason"] == "gated_out:no_same_binary"
    assert none_gated["gate"]["kept_candidates"] == 0


def test_arm_manifest_binds_config_and_memory_sha():
    track = _load("run_s3_2_experiment_m", TOOLS / "run_s3_2_experiment.py")
    expected = track.build_arm_manifest(
        eval_cases=EVAL,
        model="deepseek-flash",
        hint_policy="binary_only",
        min_similarity=0.90,
        hint_budget=3000,
        memory_k=1,
        max_localise_attempts=2,
        max_repair_attempts=2,
        memory_sha256="a" * 64,
        memory_episodes=4,
    )
    track.validate_arm_manifest(dict(expected), expected)
    assert expected["kind"] == track.MANIFEST_KIND
    assert expected["memory_sha256"] == "a" * 64

    def bad(**changes):
        mutated = dict(expected)
        mutated.update(changes)
        return mutated

    mismatch_cases = [
        bad(model="other-model"),
        bad(hint_policy="always"),
        bad(min_similarity=0.85),
        bad(hint_budget=1500),
        bad(memory_k=2),
        bad(max_localise_attempts=3),
        bad(max_repair_attempts=3),
        bad(eval_cases=list(reversed(EVAL))),
        bad(memory_sha256="b" * 64),
        bad(memory_episodes=5),
        bad(kind="other"),
    ]
    for mutated in mismatch_cases:
        with pytest.raises(ValueError, match="manifest mismatch"):
            track.validate_arm_manifest(mutated, expected)
    missing = dict(expected)
    missing.pop("memory_sha256")
    with pytest.raises(ValueError, match="missing fields"):
        track.validate_arm_manifest(missing, expected)
    with pytest.raises(ValueError, match="JSON object"):
        track.validate_arm_manifest([], expected)


def test_arm_consistency_rejects_mismatched_case_sets_and_limits():
    track = _load("run_s3_2_experiment_c", TOOLS / "run_s3_2_experiment.py")

    def arm(cases, *, model=None, limits=None):
        summary = {
            "localisation": {"cases": [{"case_id": c} for c in cases]},
            "repair": {"cases": [{"case_id": c} for c in cases]},
        }
        if model is not None:
            summary["model"] = model
        if limits is not None:
            summary["attempt_limits"] = limits
        return summary

    limits = {"max_localise_attempts": 2, "max_repair_attempts": 2}
    arms = {
        "baseline": arm(EVAL),
        "always_hints": arm(EVAL),
        "gated_hints": arm(EVAL, model="deepseek-flash", limits=limits),
    }
    track.validate_arm_consistency(
        arms, eval_cases=EVAL, model="deepseek-flash", attempt_limits=limits
    )

    # missing / extra / duplicate cases in any arm must fail before comparison
    missing = {**arms, "gated_hints": arm(EVAL[:-1])}
    with pytest.raises(ValueError, match="case set"):
        track.validate_arm_consistency(missing, eval_cases=EVAL)
    extra = {**arms, "baseline": arm(EVAL + ["extra-case"])}
    with pytest.raises(ValueError, match="case set"):
        track.validate_arm_consistency(extra, eval_cases=EVAL)
    dup = {**arms, "always_hints": arm([EVAL[0]] * len(EVAL))}
    with pytest.raises(ValueError, match="case set"):
        track.validate_arm_consistency(dup, eval_cases=EVAL)
    # repair cases missing a case while localisation matches
    broken = {
        **arms,
        "gated_hints": {
            "localisation": {"cases": [{"case_id": c} for c in EVAL]},
            "repair": {"cases": [{"case_id": c} for c in EVAL[:-1]]},
            "model": "deepseek-flash",
            "attempt_limits": limits,
        },
    }
    with pytest.raises(ValueError, match="repair case set"):
        track.validate_arm_consistency(broken, eval_cases=EVAL)
    # model / attempt limit mismatches when the arm records them
    wrong_model = {**arms, "gated_hints": arm(EVAL, model="other-model", limits=limits)}
    with pytest.raises(ValueError, match="model"):
        track.validate_arm_consistency(
            wrong_model, eval_cases=EVAL, model="deepseek-flash", attempt_limits=limits
        )
    wrong_limits = {
        **arms,
        "gated_hints": arm(
            EVAL,
            model="deepseek-flash",
            limits={"max_localise_attempts": 2, "max_repair_attempts": 3},
        ),
    }
    with pytest.raises(ValueError, match="attempt limits"):
        track.validate_arm_consistency(
            wrong_limits, eval_cases=EVAL, model="deepseek-flash", attempt_limits=limits
        )


def test_similarity_gate_085_injects_cross_binary_pairs_only(memory_mod):
    """S3.3 setup: similarity >= 0.85 admits the two high-similarity,
    different-binary pairs (121/122, similarity 0.857) plus the same-binary
    argv pair (1.0), and still excludes 125 (0.833)."""
    import hashlib

    memory = memory_mod.build_memory_from_evidence(
        evidence_dir=S2_EVIDENCE, train_cases=TRAIN, cases_dir=CASES
    )
    bindings = json.loads(
        (TOOLS.parent / "summary" / "2026-12-14-s3-memory" / "s3-summary.json").read_text(
            encoding="utf-8"
        )
    )
    assert bindings["memory"]["eval_cases_held_out"] == EVAL
    expected = {
        "cwe476-null-deref-argv-01": (True, "pattern_similarity>=0.85"),
        "juliet-cwe121-CWE129_fscanf-01": (True, "pattern_similarity>=0.85"),
        "juliet-cwe122-c_CWE129_fscanf-01": (True, "pattern_similarity>=0.85"),
        "juliet-cwe125-CWE129_fscanf-01": (False, "gated_out:similarity_below_threshold"),
    }
    for case_id in EVAL:
        case_dir = CASES / case_id
        bundle = blind_localise_bundle(case_dir)
        contract_sha = hashlib.sha256((case_dir / "contract.json").read_bytes()).hexdigest()
        fingerprint = memory_mod.case_fingerprint(bundle)
        retrieval = memory_mod.retrieve_for_case(
            memory,
            case_id=case_id,
            defect_class=bundle["contract"].get("defect_class"),
            cwe=bundle["contract"].get("cwe"),
            binary_sha256=bundle["contract"].get("binary_sha256"),
            target_function=(bundle["target_function"] or {}).get("name"),
            k=1,
            fingerprint=fingerprint,
            gate_policy="similarity",
            min_similarity=0.85,
        )
        gate = retrieval["gate"]
        assert gate is not None
        assert (gate["inject"], gate["reason"]) == expected[case_id], case_id
        if gate["inject"]:
            top = retrieval["retrieved"][0]
            assert top["case_id"] != case_id
            if case_id == "cwe476-null-deref-argv-01":
                assert "same_binary_sha256" in top["reasons"]
            else:
                assert "same_binary_sha256" not in top["reasons"]
                assert top["base_score"] == 3
                assert top["pattern_similarity"] == pytest.approx(0.8571, abs=1e-3)
            loc_hints = memory_mod.localiser_memory_hints(
                retrieval, current_contract_sha256=contract_sha, budget_chars=3000
            )
            rep_hints = memory_mod.repair_memory_hints(
                retrieval, current_contract_sha256=contract_sha, budget_chars=3000
            )
            assert loc_hints and rep_hints
            assert len(loc_hints) <= 3000 and len(rep_hints) <= 3000
        else:
            assert retrieval["retrieved"] == []
            assert memory_mod.localiser_memory_hints(retrieval) is None


def test_s3_3_similarity_gate_evidence():
    s3 = ROOT / "benchmark" / "b-line" / "summary" / "2026-12-14-s3.3-similarity-gate"
    summary = json.loads((s3 / "s3.3-summary.json").read_text(encoding="utf-8"))
    manifest = summary["manifest"]
    assert manifest["hint_policy"] == "similarity"
    assert manifest["min_similarity"] == 0.85
    assert manifest["memory_k"] == 1
    arm = summary["arms"]["gated_hints"]
    assert arm["localisation_top1_hits"] == 3
    assert arm["localisation_top3_hits"] == 4
    assert arm["repair_accepted"] == 2
    assert arm["repair_attempts"] == 6
    assert arm["guest_verifications"] == 5
    assert arm["tokens_total"] == 107762
    assert summary["arms"]["baseline"]["guest_verifications"] == 6
    assert summary["arms"]["always_hints"]["guest_verifications"] == 6
    delta = summary["comparisons"]["baseline_vs_gated_hints"]["delta"]
    assert delta["localisation_top1_hits"] == 1
    assert delta["repair_accepted"] == 1
    assert delta["guest_verifications"] == -1
    assert delta["tokens_total"] == 5071
    assert summary["comparisons"]["always_hints_vs_gated_hints"]["delta"]["tokens_total"] == -8535
    rows = {r["case_id"]: r for r in summary["similarity_and_gating"]}
    assert rows["cwe476-null-deref-argv-01"]["gated_arm_gate"]["inject"] is True
    for case_id in ("juliet-cwe121-CWE129_fscanf-01", "juliet-cwe122-c_CWE129_fscanf-01"):
        row = rows[case_id]
        assert row["gate_similarity"]["inject"] is True
        assert row["gate_binary_only"]["inject"] is False
        assert row["gated_arm_hint_chars"]["localiser"] > 0
        assert row["gated_arm_hint_chars"]["repair"] > 0
    row125 = rows["juliet-cwe125-CWE129_fscanf-01"]
    assert row125["gate_similarity"]["inject"] is False
    assert row125["gate_similarity"]["reason"] == ("gated_out:similarity_below_threshold")
    assert row125["gated_arm_hint_chars"] == {"localiser": 0, "repair": 0}
    # guest 5 vs attempts 6: 125 fscanf attempt 1 was schema-rejected pre-guest
    repair_path = (
        s3
        / "arms"
        / "similarity-gated"
        / "cases"
        / "juliet-cwe125-CWE129_fscanf-01"
        / "repair-result.json"
    )
    repair = json.loads(repair_path.read_text(encoding="utf-8"))
    assert len(repair["attempts"]) == 2
    assert [a.get("guest_executed") for a in repair["attempts"]] == [False, True]
    assert repair["guest_verifications"] == 1
    manifest_path = s3 / "arms" / "similarity-gated" / "run-manifest.json"
    assert json.loads(manifest_path.read_text(encoding="utf-8")) == manifest


def test_s3_3_guest_delta_attribution_per_comparison():
    """The guest -1 has different per-case sources depending on the reference arm."""
    s3 = ROOT / "benchmark" / "b-line" / "summary" / "2026-12-14-s3.3-similarity-gate"
    summary = json.loads((s3 / "s3.3-summary.json").read_text(encoding="utf-8"))
    argv = "cwe476-null-deref-argv-01"
    cwe125 = "juliet-cwe125-CWE129_fscanf-01"
    base = summary["comparisons"]["baseline_vs_gated_hints"]
    assert base["delta"]["guest_verifications"] == -1
    assert base["delta"]["repair_attempts"] == -1
    assert base["per_case"][argv]["guest_verifications_delta"] == -1
    assert base["per_case"][argv]["repair_attempts_delta"] == -1
    assert base["per_case"][cwe125]["guest_verifications_delta"] == 0
    assert base["per_case"][cwe125]["repair_attempts_delta"] == 0
    for key in ("always_hints_vs_gated_hints", "binary_only_vs_gated_hints"):
        cmp_doc = summary["comparisons"][key]
        assert cmp_doc["delta"]["guest_verifications"] == -1
        assert cmp_doc["delta"]["repair_attempts"] == 0
        assert cmp_doc["per_case"][argv]["guest_verifications_delta"] == 0
        assert cmp_doc["per_case"][cwe125]["guest_verifications_delta"] == -1
        assert cmp_doc["per_case"][cwe125]["repair_attempts_delta"] == 0


def test_s3_3_provenance_and_binary_only_audit(tmp_path):
    import hashlib
    import shutil
    import subprocess

    track = _load("run_s3_2_experiment_prov", TOOLS / "run_s3_2_experiment.py")
    s3 = ROOT / "benchmark" / "b-line" / "summary" / "2026-12-14-s3.3-similarity-gate"
    s3_arm = ROOT / "benchmark" / "b-line" / "summary" / "2026-12-14-s3-memory" / "arms"
    s32_arm = (
        ROOT
        / "benchmark"
        / "b-line"
        / "summary"
        / "2026-12-14-s3.2-memory-gating"
        / "arms"
        / "gated"
    )
    limits = {"max_localise_attempts": 2, "max_repair_attempts": 2}
    prov_path = s3 / "reference" / "provenance.json"
    doc, summaries, source_verification = track.validate_reference_provenance(
        prov_path, eval_cases=EVAL, model="deepseek-flash", attempt_limits=limits
    )
    assert set(summaries) == {"baseline", "always_hints", "binary_only", "prior_binary_only"}
    # source commit/path are recorded metadata by default, not silently verified
    assert source_verification["mode"] == "recorded_metadata_only"
    assert source_verification["records"] == []
    for entry in doc["arms"].values():
        full = s3 / "reference" / entry["file"]
        assert entry["sha256"] == hashlib.sha256(full.read_bytes()).hexdigest()
        assert len(entry["source_commit"]) == 40
        assert entry["source_verification"] == "recorded_metadata"
        assert entry["model"] == "deepseek-flash"
        assert entry["attempt_limits"] == limits
        assert entry["eval_cases"] == EVAL
        if entry["used_in_comparisons"]:
            required = {"summary.json"} | {f"cases/{c}/repair-result.json" for c in EVAL}
            assert required <= set(entry["evidence_files"])
            assert entry["evidence_files"]["summary.json"] == entry["sha256"]
            arm_dir = ROOT / entry["arm_dir"]
            for rel, sha in entry["evidence_files"].items():
                assert hashlib.sha256((arm_dir / rel).read_bytes()).hexdigest() == sha
        else:
            assert entry["evidence_files"] == {}
    # optional git verification: positive path when full git history is available;
    # in a shallow clone it must fail closed (never claim verification).
    git_available = all(
        subprocess.run(
            ["git", "-C", str(ROOT), "cat-file", "-e", f"{entry['source_commit']}^{{commit}}"],
            capture_output=True,
        ).returncode
        == 0
        for entry in doc["arms"].values()
    )
    if git_available:
        doc_git, _, verified = track.validate_reference_provenance(
            prov_path,
            eval_cases=EVAL,
            model="deepseek-flash",
            attempt_limits=limits,
            verify_source_git=True,
        )
        assert verified["mode"] == "git_verified"
        assert [r["arm"] for r in verified["records"]] == [
            "baseline",
            "always_hints",
            "binary_only",
            "prior_binary_only",
        ]
        assert all(r["verified"] for r in verified["records"])
        assert doc_git["arms"]["binary_only"]["source_commit"].startswith("ddf5682")
    else:
        with pytest.raises(ValueError, match="cannot resolve git source"):
            track.validate_reference_provenance(
                prov_path,
                eval_cases=EVAL,
                model="deepseek-flash",
                attempt_limits=limits,
                verify_source_git=True,
            )

    # binary-only reference arm now joins the consistency check and comparisons
    summary = json.loads((s3 / "s3.3-summary.json").read_text(encoding="utf-8"))
    assert summary["arm_consistency"]["arms"] == [
        "baseline",
        "always_hints",
        "gated_hints",
        "binary_only",
    ]
    assert summary["arms"]["binary_only"]["tokens_total"] == 120485
    assert summary["arms"]["binary_only"]["guest_verifications"] == 6
    cmp_doc = summary["comparisons"]["binary_only_vs_gated_hints"]
    assert cmp_doc["delta"]["tokens_total"] == -12723
    assert cmp_doc["delta"]["localisation_top1_hits"] == 0
    assert cmp_doc["delta"]["repair_accepted"] == 0
    assert cmp_doc["delta"]["guest_verifications"] == -1
    assert summary["reference_provenance"]["validated"] is True
    assert set(summary["reference_provenance"]["entries"]) == {
        "baseline",
        "always_hints",
        "binary_only",
        "prior_binary_only",
    }
    ref_prov = summary["reference_provenance"]
    assert ref_prov["source_verification"]["mode"] == "git_verified"
    assert summary["controls"]["reference_provenance_enforced"] is True
    assert summary["controls"]["source_commit_verified"] is True
    assert summary["controls"]["reference_arms_checked"] == [
        "baseline",
        "always_hints",
        "binary_only",
    ]
    track.validate_arm_consistency(
        {
            "baseline": summaries["baseline"],
            "always_hints": summaries["always_hints"],
            "gated_hints": json.loads(
                (s3 / "arms" / "similarity-gated" / "summary.json").read_text(encoding="utf-8")
            ),
            "binary_only": summaries["binary_only"],
        },
        eval_cases=EVAL,
        model="deepseek-flash",
        attempt_limits=limits,
    )

    def fresh_ref():
        td = tmp_path / "ref"
        if td.exists():
            shutil.rmtree(td)
        shutil.copytree(s3 / "reference", td)
        return td

    # tamper: summary bytes changed -> hash mismatch
    td = fresh_ref()
    p = td / "binary-only-summary.json"
    p.write_text(p.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="sha256 mismatch"):
        track.validate_reference_provenance(
            td / "provenance.json", eval_cases=EVAL, model="deepseek-flash", attempt_limits=limits
        )
    # tamper: provenance metadata mismatches
    for mutate, match in (
        (lambda d: d["arms"]["binary_only"].update({"model": "other"}), "model"),
        (
            lambda d: d["arms"]["binary_only"].update(
                {"attempt_limits": {"max_localise_attempts": 2, "max_repair_attempts": 3}}
            ),
            "attempt limits",
        ),
        (lambda d: d["arms"]["binary_only"].update({"eval_cases": EVAL[:-1]}), "eval case set"),
        (lambda d: d["arms"]["binary_only"].update({"source_commit": "abc"}), "source_commit"),
        (
            lambda d: d["arms"]["binary_only"].update({"source_verification": "git_verified"}),
            "source_verification",
        ),
        (
            lambda d: d["arms"]["binary_only"].update({"used_in_comparisons": False}),
            "evidence_files must be empty",
        ),
        (
            lambda d: d["arms"]["baseline"].update(
                {"used_in_comparisons": False, "evidence_files": {}}
            ),
            "must be marked used_in_comparisons",
        ),
        (
            lambda d: d["arms"]["binary_only"]["evidence_files"].pop(
                f"cases/{EVAL[0]}/repair-result.json"
            ),
            "missing required",
        ),
        (
            lambda d: d["arms"]["binary_only"]["evidence_files"].update(
                {f"cases/{EVAL[0]}/repair-result.json": "0" * 64}
            ),
            "sha256 mismatch",
        ),
        (lambda d: d["arms"].pop("baseline"), "must cover baseline"),
        (lambda d: d.update({"kind": "other"}), "kind"),
        (lambda d: d["arms"]["binary_only"].pop("sha256"), "missing fields"),
    ):
        td = fresh_ref()
        doc2 = json.loads((td / "provenance.json").read_text(encoding="utf-8"))
        mutate(doc2)
        (td / "provenance.json").write_text(json.dumps(doc2), encoding="utf-8")
        with pytest.raises(ValueError, match=match):
            track.validate_reference_provenance(
                td / "provenance.json",
                eval_cases=EVAL,
                model="deepseek-flash",
                attempt_limits=limits,
            )

    # tamper: per-case evidence file in a runtime arm dir (summary hash intact)
    td = tmp_path / "runtime_baseline"
    if td.exists():
        shutil.rmtree(td)
    shutil.copytree(s3_arm / "baseline", td)
    arm_dirs = {"baseline": td, "always_hints": s3_arm / "memory", "binary_only": s32_arm}
    repair_rel = f"cases/{EVAL[0]}/repair-result.json"
    original = (td / repair_rel).read_text(encoding="utf-8")
    (td / repair_rel).write_text(original + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="evidence file.*sha256 mismatch"):
        track.validate_reference_provenance(
            prov_path,
            eval_cases=EVAL,
            model="deepseek-flash",
            attempt_limits=limits,
            arm_dirs=arm_dirs,
        )
    (td / repair_rel).unlink()
    with pytest.raises(ValueError, match="evidence file missing"):
        track.validate_reference_provenance(
            prov_path,
            eval_cases=EVAL,
            model="deepseek-flash",
            attempt_limits=limits,
            arm_dirs=arm_dirs,
        )
    # git verification rejects a commit that is not resolvable / not matching
    td = fresh_ref()
    doc2 = json.loads((td / "provenance.json").read_text(encoding="utf-8"))
    doc2["arms"]["binary_only"]["source_commit"] = "0" * 40
    (td / "provenance.json").write_text(json.dumps(doc2), encoding="utf-8")
    with pytest.raises(ValueError, match="cannot resolve git source"):
        track.validate_reference_provenance(
            td / "provenance.json",
            eval_cases=EVAL,
            model="deepseek-flash",
            attempt_limits=limits,
            verify_source_git=True,
        )
    # CLI guards: --extra-reference-dir must not be a silent no-op
    runner = TOOLS / "run_s3_2_experiment.py"
    proc = subprocess.run(
        [
            sys.executable,
            str(runner),
            "--out",
            str(tmp_path / "cli1"),
            "--extra-reference-dir",
            "binary_only=x",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode != 0
    assert "--extra-reference-dir requires --reference-provenance" in (proc.stdout + proc.stderr)
    proc = subprocess.run(
        [
            sys.executable,
            str(runner),
            "--out",
            str(tmp_path / "cli2"),
            "--reference-provenance",
            str(prov_path),
            "--extra-reference-dir",
            "binary_only=" + str(s32_arm),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode != 0
    assert "requires matching --extra-reference NAME=FILE" in (proc.stdout + proc.stderr)
    proc = subprocess.run(
        [
            sys.executable,
            str(runner),
            "--out",
            str(tmp_path / "cli3"),
            "--extra-reference",
            "binary_only=binary-only-summary.json",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode != 0
    assert "--extra-reference requires --reference-provenance" in (proc.stdout + proc.stderr)


def test_arm_metrics_fail_closed_on_missing_or_inconsistent_repair_evidence(memory_mod, tmp_path):
    import shutil

    src = S3_EVIDENCE / "arms" / "baseline"
    arm = tmp_path / "baseline"
    shutil.copytree(src, arm)
    repair_rel = f"cases/{EVAL[0]}/repair-result.json"
    # missing per-case evidence must not be silently counted as 0 attempts
    (arm / repair_rel).unlink()
    with pytest.raises(ValueError, match="repair-result.json is missing"):
        memory_mod._arm_metrics(arm)
    with pytest.raises(ValueError, match="repair-result.json is missing"):
        memory_mod.compare_arms(arm, S3_EVIDENCE / "arms" / "memory")
    # corrupt declared guest_verifications must fail closed too
    arm2 = tmp_path / "baseline2"
    shutil.copytree(src, arm2)
    repair_path = arm2 / repair_rel
    repair = json.loads(repair_path.read_text(encoding="utf-8"))
    repair["guest_verifications"] = 99
    repair_path.write_text(json.dumps(repair), encoding="utf-8")
    with pytest.raises(ValueError, match="guest_verifications mismatch"):
        memory_mod._arm_metrics(arm2)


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
        S3_EVIDENCE / "arms" / "baseline", S3_EVIDENCE / "arms" / "memory"
    )
    assert cmp["delta"]["guest_verifications"] == 0
    assert cmp["delta"]["repair_accepted"] == 1
    assert cmp["transfer"]["negative_transfer_cases"] == []
    summary = json.loads((S3_EVIDENCE / "s3-summary.json").read_text(encoding="utf-8"))
    exp = summary["experiment_a_cross_case"]
    assert exp["baseline"]["guest_verifications"] == 6
    assert exp["memory"]["guest_verifications"] == 6
    assert exp["delta"]["guest_verifications"] == 0
    assert summary["experiment_b_case_memory"]["totals"]["baseline_ai_calls"] == 4
    assert summary["experiment_b_case_memory"]["totals"]["baseline_guest_verifications"] == 2
    assert summary["experiment_b_case_memory"]["totals"]["memory_guest_verifications"] == 2
