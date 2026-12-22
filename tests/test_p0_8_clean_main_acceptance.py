"""Tests for the read-only P0-8 clean-main acceptance aggregator (module:infra)."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import subprocess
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
        shutil.copy2(FIXTURES / "test_p0_8_fixture.py", target / "test_p0_8_fixture.py")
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


def test_frozen_pass_missing_or_skipped_is_not_run(tmp_path: Path, capsys) -> None:
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(tmp_path, [(_node(1), "skipped"), (_node(3), "passed")])
    code = main(_args(repo, base, head, junit_dir))
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    by_id = {c["case_id"]: c for c in report["cases"]}
    assert by_id["FIX-01"]["delta_classification"] == "not_run"
    assert by_id["FIX-01"]["frozen_status"] == "PASS"
    assert by_id["FIX-03"]["delta_classification"] == "unchanged"
    assert by_id["FIX-04"]["delta_classification"] == "not_run"


def test_missing_source_nodes_cannot_make_candidate(tmp_path: Path, capsys) -> None:
    repo, base, head = _make_repo(tmp_path, include_tests=False)
    junit_dir = _junit(tmp_path, [(n, "passed") for n in _all_nodes()])
    code = main(_args(repo, base, head, junit_dir))
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["candidate_for_m1_review"] == []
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
    assert code == 0
    by_id = {c["case_id"]: c for c in report["cases"]}
    assert by_id["FIX-01"]["evidence_verification"]["status"] == "verified"
    (evidence_dir / "raw" / "evidence.txt").write_text("tampered\n")
    code = main(_args(repo, base, head, junit_dir, evidence_root=str(evidence_dir)))
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    by_id = {c["case_id"]: c for c in report["cases"]}
    item = by_id["FIX-01"]["evidence_verification"]["items"][0]
    assert item["status"] == "sha_mismatch"
    # unsafe path in register evidence_refs
    reg = json.loads((tmp_path / "p0b-register.json").read_text())
    reg["cases"][0]["evidence_refs"] = ["../outside sha256=" + "0" * 64]
    reg_path = tmp_path / "unsafe-register.json"
    reg_path.write_text(json.dumps(reg))
    code = main(
        _args(repo, base, head, junit_dir, register=reg_path, evidence_root=str(evidence_dir))
    )
    report = json.loads(capsys.readouterr().out)
    assert code == 0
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
    assert code1 == code2 == 0
    assert out1 == out2
    report = json.loads(out1)
    assert report["observed_counts"] == {"missing": 36}
    assert json_out.read_text() == out1
    markdown = md_out.read_text()
    assert "NOT_ACCEPTED_M1_PENDING" in markdown
    assert "FIX-01" in markdown
    assert _git(repo, "status", "--porcelain").stdout.strip() == ""
    assert before == {
        "register": hashlib.sha256((tmp_path / "p0b-register.json").read_bytes()).hexdigest(),
        "mapping": hashlib.sha256((tmp_path / "p0b-mapping.json").read_bytes()).hexdigest(),
    }
