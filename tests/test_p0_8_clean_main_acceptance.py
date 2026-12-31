"""Tests for the read-only P0-8 clean-main acceptance aggregator (module:infra)."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import subprocess
from collections import Counter
from pathlib import Path

from scripts.p0_8_clean_main_acceptance import main

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "p0_8_clean_main_acceptance"
BASE_MAIN = "cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0"


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            *args,
        ],
        capture_output=True,
        text=True,
        check=True,
    )


def _make_repo(tmp_path: Path, *, include_tests: bool = True) -> tuple[Path, str, str]:
    repo = tmp_path / "candidate-repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "README.md").write_text("fixture\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD").stdout.strip()
    if include_tests:
        target = repo / "tests" / "sample"
        target.mkdir(parents=True)
        shutil.copy2(FIXTURES / "p0_8_fixture_source.py", target / "test_p0_8_fixture.py")
        _git(repo, "add", "tests")
    else:
        (repo / "candidate.txt").write_text("candidate\n", encoding="utf-8")
        _git(repo, "add", "candidate.txt")
    _git(repo, "commit", "-q", "-m", "candidate")
    head = _git(repo, "rev-parse", "HEAD").stdout.strip()
    for name, out_name in (
        ("register.json", "p0b-register.json"),
        ("mapping.json", "p0b-mapping.json"),
    ):
        doc = json.loads((FIXTURES / name).read_text())
        doc["base_main_sha"] = base
        (tmp_path / out_name).write_text(json.dumps(doc), encoding="utf-8")
    return repo, base, head


def _junit(tmp_path: Path, cases: list[tuple[str, str]], *, filename: str = "run.xml") -> Path:
    directory = tmp_path / "junit"
    directory.mkdir(exist_ok=True)
    body = []
    for node, outcome in cases:
        name = node.split("::")[-1]
        child = ""
        if outcome == "failed":
            child = "<failure message='fixture failure'/>"
        elif outcome == "error":
            child = "<error message='fixture error'/>"
        elif outcome == "skipped":
            child = "<skipped/>"
        body.append(
            f'<testcase classname="tests.sample.test_p0_8_fixture" name="{name}">{child}</testcase>'
        )
    (directory / filename).write_text(
        '<?xml version="1.0" encoding="utf-8"?><testsuite name="fixture">'
        + "".join(body)
        + "</testsuite>\n",
        encoding="utf-8",
    )
    return directory


def _args(
    repo: Path,
    base: str,
    head: str,
    junit_dir: Path,
    register: Path | None = None,
    mapping: Path | None = None,
    **extra: str,
) -> list[str]:
    args = [
        "--source-root",
        str(repo),
        "--candidate-head",
        head,
        "--base-main-sha",
        base,
        "--register",
        str(register or repo.parent / "p0b-register.json"),
        "--mapping",
        str(mapping or repo.parent / "p0b-mapping.json"),
        "--run-id",
        "RUN_FIXTURE",
        "--junit-dir",
        str(junit_dir),
    ]
    for key, value in extra.items():
        args.extend(["--" + key.replace("_", "-"), value])
    return args


def _node(index: int) -> str:
    return f"tests/sample/test_p0_8_fixture.py::test_case_{index:02d}"


def _all_nodes() -> list[str]:
    return [_node(i) for i in range(1, 37)]


def test_valid_baseline_never_upgrades_frozen_statuses(tmp_path: Path, capsys) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(tmp_path, [(n, "passed") for n in _all_nodes()])
    code = main(_args(repo, base, head, junit_dir))
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["acceptance_decision"] == "NOT_ACCEPTED_M1_PENDING"
    assert report["frozen_denominator"] == 36
    assert report["frozen_counts"] == {"PASS": 18, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 5}
    assert report["observed_counts"] == {"passed": 36}
    assert report["delta_counts"] == {"candidate_for_m1_review": 18, "unchanged": 18}
    assert len(report["regressions"]) == 0
    assert len(report["candidate_for_m1_review"]) == 18
    assert report["required_pass_incomplete"] == []
    assert report["evidence_issues"] == 0
    assert len(report["report_sha256"]) == 64
    assert report["candidate"]["main_ref"] is None
    by_id = {c["case_id"]: c for c in report["cases"]}
    for i in range(1, 19):
        assert by_id[f"FIX-{i:02d}"]["frozen_status"] == "PASS"
        assert by_id[f"FIX-{i:02d}"]["delta_classification"] == "unchanged"
    for i in range(19, 37):
        assert by_id[f"FIX-{i:02d}"]["frozen_status"] != "PASS"
        assert by_id[f"FIX-{i:02d}"]["delta_classification"] == "candidate_for_m1_review"
        assert "NOT upgraded" in by_id[f"FIX-{i:02d}"]["non_promotion_reason"]


def test_missing_skipped_and_partial_only(tmp_path: Path, capsys) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(
        tmp_path,
        [(_node(19), "passed"), (_node(20), "skipped"), (_node(2), "failed")],
    )
    code = main(_args(repo, base, head, junit_dir))
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    by_id = {c["case_id"]: c for c in report["cases"]}
    assert by_id["FIX-19"]["frozen_status"] == "PARTIAL"
    assert by_id["FIX-19"]["delta_classification"] == "candidate_for_m1_review"
    assert by_id["FIX-20"]["delta_classification"] == "unchanged"
    assert by_id["FIX-20"]["observed"] == "skipped"
    assert by_id["FIX-01"]["observed"] == "missing"
    assert by_id["FIX-01"]["delta_classification"] == "not_run"
    assert by_id["FIX-02"]["delta_classification"] == "regression"
    assert report["regressions"] == ["FIX-02"]
    assert "FIX-01" in report["required_pass_incomplete"]
    assert "FIX-02" in report["required_pass_incomplete"]


def test_frozen_pass_missing_or_skipped_is_not_run(tmp_path: Path, capsys) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(tmp_path, [(_node(1), "skipped"), (_node(3), "passed")])
    code = main(_args(repo, base, head, junit_dir))
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    by_id = {c["case_id"]: c for c in report["cases"]}
    assert by_id["FIX-01"]["delta_classification"] == "not_run"
    assert by_id["FIX-01"]["frozen_status"] == "PASS"
    assert by_id["FIX-03"]["delta_classification"] == "unchanged"
    assert by_id["FIX-04"]["delta_classification"] == "not_run"
    assert "FIX-01" in report["required_pass_incomplete"]
    assert "FIX-04" in report["required_pass_incomplete"]
    assert "FIX-03" not in report["required_pass_incomplete"]


def test_missing_source_nodes_cannot_make_candidate(tmp_path: Path, capsys) -> None:
    repo, base, head = _make_repo(tmp_path, include_tests=False)
    junit_dir = _junit(tmp_path, [(n, "passed") for n in _all_nodes()])
    code = main(_args(repo, base, head, junit_dir))
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    assert report["candidate_for_m1_review"] == []
    assert len(report["required_pass_incomplete"]) == 18
    by_id = {c["case_id"]: c for c in report["cases"]}
    assert all(not c["all_mapped_nodes_present"] for c in report["cases"])
    assert by_id["FIX-19"]["delta_classification"] == "unchanged"
    assert by_id["FIX-01"]["delta_classification"] == "not_run"
    assert all(not c["observations"][0]["node_present"] for c in report["cases"])


def test_register_mapping_and_input_errors(tmp_path: Path) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(tmp_path, [])
    reg = json.loads((tmp_path / "p0b-register.json").read_text())
    bad_reg = copy.deepcopy(reg)
    bad_reg["counts"]["PASS"] = 19
    bad_reg_path = tmp_path / "bad-register.json"
    bad_reg_path.write_text(json.dumps(bad_reg))
    assert main(_args(repo, base, head, junit_dir, register=bad_reg_path)) == 2
    mapping = json.loads((tmp_path / "p0b-mapping.json").read_text())
    bad_map = copy.deepcopy(mapping)
    bad_map["cases"][0]["frozen_status"] = "PARTIAL"
    bad_map_path = tmp_path / "bad-mapping.json"
    bad_map_path.write_text(json.dumps(bad_map))
    assert main(_args(repo, base, head, junit_dir, mapping=bad_map_path)) == 2
    # head mismatch
    assert main(_args(repo, base, "0" * 40, junit_dir)) == 2
    # base commit missing
    assert main(_args(repo, "f" * 40, head, junit_dir)) == 2
    # dirty worktree
    (repo / "untracked.txt").write_text("dirty\n")
    assert main(_args(repo, base, head, junit_dir)) == 2


def test_junit_malformed_duplicate_and_dtd_rejected(tmp_path: Path) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = tmp_path / "junit"
    junit_dir.mkdir()
    (junit_dir / "bad.xml").write_text("<testsuite><testcase", encoding="utf-8")
    assert main(_args(repo, base, head, junit_dir)) == 2
    (junit_dir / "bad.xml").unlink()
    (junit_dir / "a.xml").write_text(
        "<testsuite><testcase classname='tests.sample.test_p0_8_fixture' name='test_case_01'/></testsuite>"  # noqa: E501
    )
    (junit_dir / "b.xml").write_text(
        "<testsuite><testcase classname='tests.sample.test_p0_8_fixture' name='test_case_01'/></testsuite>"  # noqa: E501
    )
    assert main(_args(repo, base, head, junit_dir)) == 2
    (junit_dir / "b.xml").unlink()
    (junit_dir / "a.xml").write_text(
        "<!DOCTYPE testsuite [<!ENTITY x 'y'>]><testsuite><testcase classname='tests.sample.test_p0_8_fixture' name='test_case_01'/></testsuite>"  # noqa: E501
    )
    assert main(_args(repo, base, head, junit_dir)) == 2


def test_evidence_root_verifies_and_rejects_unsafe_paths(tmp_path: Path, capsys) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(tmp_path, [(_node(1), "passed")])
    evidence_dir = tmp_path / "evidence"
    shutil.copytree(FIXTURES / "evidence", evidence_dir)
    code = main(_args(repo, base, head, junit_dir, evidence_root=str(evidence_dir)))
    report = json.loads(capsys.readouterr().out)
    assert code == 1  # other frozen PASS cases are still missing; evidence itself verifies
    by_id = {c["case_id"]: c for c in report["cases"]}
    assert by_id["FIX-01"]["evidence_verification"]["status"] == "verified"
    assert report["evidence_issues"] == 0
    (evidence_dir / "raw" / "evidence.txt").write_text("tampered\n")
    code = main(_args(repo, base, head, junit_dir, evidence_root=str(evidence_dir)))
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    by_id = {c["case_id"]: c for c in report["cases"]}
    item = by_id["FIX-01"]["evidence_verification"]["items"][0]
    assert item["status"] == "sha_mismatch"
    assert report["evidence_issues"] >= 1
    # unsafe path in register/mapping evidence_refs (both must stay in sync)
    reg = json.loads((tmp_path / "p0b-register.json").read_text())
    mapping = json.loads((tmp_path / "p0b-mapping.json").read_text())
    unsafe_refs = ["../outside sha256=" + "0" * 64]
    reg["cases"][0]["evidence_refs"] = unsafe_refs
    mapping["cases"][0]["evidence_refs"] = unsafe_refs
    reg_path = tmp_path / "unsafe-register.json"
    map_path = tmp_path / "unsafe-mapping.json"
    reg_path.write_text(json.dumps(reg))
    map_path.write_text(json.dumps(mapping))
    code = main(
        _args(
            repo,
            base,
            head,
            junit_dir,
            register=reg_path,
            mapping=map_path,
            evidence_root=str(evidence_dir),
        )
    )
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    by_id = {c["case_id"]: c for c in report["cases"]}
    assert by_id["FIX-01"]["evidence_verification"]["items"][0]["status"] == "unsafe_path"


def test_unmapped_junit_is_ignored_and_deterministic_read_only(tmp_path: Path, capsys) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = tmp_path / "junit"
    junit_dir.mkdir()
    (junit_dir / "unmapped.xml").write_text(
        "<testsuite><testcase classname='tests.sample.unknown' name='test_unknown'/></testsuite>",
        encoding="utf-8",
    )
    json_out = tmp_path / "out" / "report.json"
    md_out = tmp_path / "out" / "report.md"
    args = _args(repo, base, head, junit_dir, json_out=str(json_out), markdown_out=str(md_out))
    before = {
        "register": hashlib.sha256((tmp_path / "p0b-register.json").read_bytes()).hexdigest(),
        "mapping": hashlib.sha256((tmp_path / "p0b-mapping.json").read_bytes()).hexdigest(),
    }
    code1 = main(args)
    out1 = capsys.readouterr().out
    code2 = main(args)
    out2 = capsys.readouterr().out
    assert code1 == code2 == 1
    assert out1 == out2
    report = json.loads(out1)
    assert report["observed_counts"] == {"missing": 36}
    assert report["required_pass_incomplete"] == [f"FIX-{i:02d}" for i in range(1, 19)]
    assert len(report["report_sha256"]) == 64
    assert json_out.read_text() == out1
    markdown = md_out.read_text()
    assert "NOT_ACCEPTED_M1_PENDING" in markdown
    assert "FIX-01" in markdown
    assert _git(repo, "status", "--porcelain").stdout.strip() == ""
    assert before == {
        "register": hashlib.sha256((tmp_path / "p0b-register.json").read_bytes()).hexdigest(),
        "mapping": hashlib.sha256((tmp_path / "p0b-mapping.json").read_bytes()).hexdigest(),
    }


def test_denominator_duplicate_ids_and_malformed_inputs(tmp_path: Path) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(tmp_path, [])
    reg = json.loads((tmp_path / "p0b-register.json").read_text())
    mapping = json.loads((tmp_path / "p0b-mapping.json").read_text())
    # 35 cases
    short = copy.deepcopy(reg)
    short["cases"] = short["cases"][:-1]
    short["counts"]["NOT_RUN"] -= 1
    short_path = tmp_path / "short-register.json"
    short_path.write_text(json.dumps(short))
    assert main(_args(repo, base, head, junit_dir, register=short_path)) == 2
    # duplicate case id
    dup = copy.deepcopy(reg)
    dup["cases"][-1] = copy.deepcopy(dup["cases"][0])
    dup["counts"] = {"PASS": 19, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 4}
    dup_path = tmp_path / "dup-register.json"
    dup_path.write_text(json.dumps(dup))
    assert main(_args(repo, base, head, junit_dir, register=dup_path)) == 2
    # malformed JSON
    malformed = tmp_path / "malformed-register.json"
    malformed.write_text("{not-json")
    assert main(_args(repo, base, head, junit_dir, register=malformed)) == 2
    # missing required test nodes / evidence refs in mapping
    bad_map = copy.deepcopy(mapping)
    del bad_map["cases"][0]["required_test_nodes"]
    bad_map_path = tmp_path / "bad-map-nodes.json"
    bad_map_path.write_text(json.dumps(bad_map))
    assert main(_args(repo, base, head, junit_dir, mapping=bad_map_path)) == 2
    bad_refs = copy.deepcopy(mapping)
    bad_refs["cases"][0]["evidence_refs"] = ["raw/other.txt"]
    bad_refs_path = tmp_path / "bad-map-refs.json"
    bad_refs_path.write_text(json.dumps(bad_refs))
    assert main(_args(repo, base, head, junit_dir, mapping=bad_refs_path)) == 2


def test_forged_acceptance_decision_is_rejected(tmp_path: Path) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(tmp_path, [(_node(1), "passed")])
    for name in ("p0b-register.json", "p0b-mapping.json"):
        doc = json.loads((tmp_path / name).read_text())
        doc["acceptance_decision"] = "ACCEPTED"
        bad = tmp_path / ("forged-" + name)
        bad.write_text(json.dumps(doc))
        arg = "register" if "register" in name else "mapping"
        kwargs = {arg: bad}
        assert main(_args(repo, base, head, junit_dir, **kwargs)) == 2


def test_matrix_records_hashes_and_main_ref(tmp_path: Path, capsys) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(tmp_path, [(_node(1), "passed")])
    matrix = tmp_path / "matrix.json"
    records = tmp_path / "records.json"
    matrix.write_text('{"matrix": true}' + "\n")
    records.write_text('{"records": true}' + "\n")
    # default fixture hashes are fake -> mismatch
    assert main(_args(repo, base, head, junit_dir, matrix_file=str(matrix))) == 2
    # update hashes in temp register/mapping and pass matching files
    reg = json.loads((tmp_path / "p0b-register.json").read_text())
    mapping = json.loads((tmp_path / "p0b-mapping.json").read_text())
    reg["matrix_sha256"] = hashlib.sha256(matrix.read_bytes()).hexdigest()
    reg["records_sha256"] = hashlib.sha256(records.read_bytes()).hexdigest()
    (tmp_path / "hash-register.json").write_text(json.dumps(reg))
    (tmp_path / "hash-mapping.json").write_text(json.dumps(mapping))
    code = main(
        _args(
            repo,
            base,
            head,
            junit_dir,
            register=tmp_path / "hash-register.json",
            mapping=tmp_path / "hash-mapping.json",
            matrix_file=str(matrix),
            records_file=str(records),
        )
    )
    report = json.loads(capsys.readouterr().out)
    assert code == 1  # PASS cases still missing except FIX-01
    assert report["inputs"]["matrix_sha256"] == reg["matrix_sha256"]
    assert report["inputs"]["records_sha256"] == reg["records_sha256"]
    # records mismatch
    records.write_text('{"records": false}' + "\n")
    assert (
        main(
            _args(
                repo,
                base,
                head,
                junit_dir,
                register=tmp_path / "hash-register.json",
                mapping=tmp_path / "hash-mapping.json",
                records_file=str(records),
            )
        )
        == 2
    )
    # main-ref mismatch: local main stays at base while candidate is head
    _git(repo, "branch", "-f", "main", base)
    assert main(_args(repo, base, head, junit_dir, main_ref="main")) == 2
    _git(repo, "branch", "-f", "main", head)
    code = main(_args(repo, base, head, junit_dir, main_ref="main"))
    report = json.loads(capsys.readouterr().out)
    assert code == 1
    assert report["candidate"]["main_ref"] == "main"
    assert report["candidate"]["main_ref_commit"] == head


EXPECTED_CASE_IDS = (
    "ADM-01",
    "ADM-02",
    "ADM-03",
    "ART-01",
    "ART-02",
    "ART-03",
    "ART-04",
    "ART-05",
    "ART-06",
    "APR-01",
    "APR-02",
    "APR-03",
    "APR-04",
    "CON-01",
    "CON-02",
    "CON-03",
    "CON-04",
    "STR-01",
    "STR-02",
    "ENG-01",
    "EVI-01",
    "EVI-02",
    "EVI-03",
    "EVI-04",
    "EVI-05",
    "EVI-06",
    "EVI-07",
    "GUI-01",
    "GUI-02",
    "GUI-03",
    "GUI-04",
    "GUI-05",
    "GUI-06",
    "GUI-07",
    "REL-01",
    "REL-02",
)
EXPECTED_CASE_CATEGORY = {
    "ADM": "Admission",
    "ART": "Artifact",
    "APR": "Approval",
    "CON": "Concurrency",
    "STR": "Strategy",
    "ENG": "Engine",
    "EVI": "Evidence",
    "GUI": "GUI_API_CLI",
    "REL": "Release_boundary",
}
EXPECTED_CASE_COUNTS = {"PASS": 18, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 5}


def test_committed_36_case_manifest_is_complete_and_mapping_covers_all_ids() -> None:
    """The frozen #419 register and clean-main mapping must cover all 36 IDs.

    Completeness only: frozen counts and categories are existing schema values
    and are not changed here or by this PR.
    """
    root = Path(__file__).resolve().parents[1]
    register = json.loads(
        (root / "docs" / "acceptance" / "p0-8-residual-register.json").read_text(
            encoding="utf-8"
        )
    )
    mapping = json.loads(
        (root / "docs" / "acceptance" / "p0-8-clean-main-mapping.json").read_text(
            encoding="utf-8"
        )
    )
    assert register["frozen_denominator"] == 36
    assert mapping["frozen_denominator"] == 36
    assert register["counts"] == EXPECTED_CASE_COUNTS
    assert mapping["frozen_counts"] == EXPECTED_CASE_COUNTS
    assert mapping["base_main_sha"] == register["base_main_sha"]

    register_cases = register["cases"]
    mapping_cases = mapping["cases"]
    assert len(register_cases) == len(mapping_cases) == 36
    assert [case["case_id"] for case in register_cases] == list(EXPECTED_CASE_IDS)
    assert [case["case_id"] for case in mapping_cases] == list(EXPECTED_CASE_IDS)

    for case in register_cases:
        prefix = case["case_id"].split("-")[0]
        assert case["category"] == EXPECTED_CASE_CATEGORY[prefix], case["case_id"]
    assert Counter(case["category"] for case in register_cases) == Counter(
        {
            "Admission": 3,
            "Artifact": 6,
            "Approval": 4,
            "Concurrency": 4,
            "Strategy": 2,
            "Engine": 1,
            "Evidence": 7,
            "GUI_API_CLI": 7,
            "Release_boundary": 2,
        }
    )
    assert Counter(case["result_status"] for case in register_cases) == Counter(
        EXPECTED_CASE_COUNTS
    )

    register_by_id = {case["case_id"]: case for case in register_cases}
    mapping_by_id = {case["case_id"]: case for case in mapping_cases}
    assert set(register_by_id) == set(mapping_by_id) == set(EXPECTED_CASE_IDS)
    for case_id in EXPECTED_CASE_IDS:
        assert mapping_by_id[case_id]["frozen_status"] == register_by_id[case_id][
            "result_status"
        ], case_id
        assert mapping_by_id[case_id]["category"] == register_by_id[case_id][
            "category"
        ], case_id


CURRENT_MAIN_SHA = "dd6bc071ea53e41655a2b101689dbd044362df0a"
CURRENT_MAIN_PREFIX = "dd6bc071"
CURRENT_MAIN_PUSH_RUN_ID = 51604096640
CURRENT_DOCUMENT_DATE = "2026-12-25"
CURRENT_MAIN_DOCS = (
    "docs/acceptance/p0-8-clean-main-acceptance.md",
    "docs/acceptance/p0-8-capture-trust-boundary-matrix.md",
    "docs/acceptance/p0-8-clean-main-review-checklist.md",
    "docs/acceptance/p0-8-evidence-workflow-proposal.md",
    "docs/acceptance/p0-8-owner-runbook.md",
)


def test_current_main_refresh_docs_pin_dd6bc071_and_run_51604096640() -> None:
    """Docs/preflight/template must pin current main dd6bc071 and run 51604096640.

    Old current-main values may appear only on clearly labeled historical lines.
    Runtime capture fields stay NOT_RUN/null and the 36-case boundary is unchanged.
    """
    root = Path(__file__).resolve().parents[1]
    preflight = json.loads(
        (root / "docs" / "acceptance" / "p0-8-main-capture-preflight.json").read_text(
            encoding="utf-8"
        )
    )
    template = json.loads(
        (
            root / "docs" / "acceptance" / "p0-8-main-capture-result-template.json"
        ).read_text(encoding="utf-8")
    )
    assert preflight["main_sha_expected"] == CURRENT_MAIN_SHA
    assert preflight["main_sha_expected_prefix"] == CURRENT_MAIN_PREFIX
    assert preflight["base_main_sha"] == CURRENT_MAIN_SHA
    assert preflight["document_date"] == CURRENT_DOCUMENT_DATE
    assert preflight["status"] == "NOT_RUN"
    assert preflight["accepted"] is False
    assert preflight["m1_acceptance"] == "PENDING"
    detail = preflight["blocker"]["detail"]
    assert CURRENT_MAIN_PREFIX in detail
    assert str(CURRENT_MAIN_PUSH_RUN_ID) in detail
    assert "test success" in detail
    assert "modules skipped" in detail
    assert "not a double-green run" in detail
    assert "p0-8-evidence.yml" in detail and "not on main" in detail
    assert "workflow scope" in detail

    assert template["document_date"] == CURRENT_DOCUMENT_DATE
    assert template["expected"]["main_sha"] == CURRENT_MAIN_SHA
    assert template["status"] == "NOT_RUN" and template["result"] == "NOT_RUN"
    assert template["accepted"] is False and template["m1_acceptance"] == "PENDING"

    preflight_text = json.dumps(preflight)
    template_text = json.dumps(template)
    for old in ("3e85fa1c", "51532584384"):
        assert old not in preflight_text, old
        assert old not in template_text, old

    for rel in CURRENT_MAIN_DOCS:
        text = (root / rel).read_text(encoding="utf-8")
        assert CURRENT_MAIN_PREFIX in text, rel
        assert str(CURRENT_MAIN_PUSH_RUN_ID) in text, rel
        assert "modules" in text and "skipped" in text, rel
        assert "not a double-green run" in text, rel
        for line in text.splitlines():
            for old in ("3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7", "51532584384"):
                if old in line:
                    lowered = line.lower()
                    assert any(
                        marker in lowered
                        for marker in ("historical", "superseded", "prior", "previous")
                    ), (rel, old, line)

    matrix = (root / "docs" / "acceptance" / "p0-8-capture-trust-boundary-matrix.md").read_text(
        encoding="utf-8"
    )
    assert "api_capture_verified" in matrix
    assert "trusted_capture_attested" in matrix
    assert not (root / ".github" / "workflows" / "p0-8-evidence.yml").exists()

    register = json.loads(
        (root / "docs" / "acceptance" / "p0-8-residual-register.json").read_text(
            encoding="utf-8"
        )
    )
    mapping = json.loads(
        (root / "docs" / "acceptance" / "p0-8-clean-main-mapping.json").read_text(
            encoding="utf-8"
        )
    )
    assert register["frozen_denominator"] == 36
    assert mapping["frozen_denominator"] == 36
    assert register["counts"] == EXPECTED_CASE_COUNTS
    assert mapping["frozen_counts"] == EXPECTED_CASE_COUNTS
    assert [c["case_id"] for c in register["cases"]] == list(EXPECTED_CASE_IDS)
    assert [c["case_id"] for c in mapping["cases"]] == list(EXPECTED_CASE_IDS)
